// objc domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "analysis.h"
#import "dh_symtab.h"
#import "dh_event.h"
#import "dh_files.h"
#import "log_store.h"
#include <string.h>
#include <math.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dlfcn.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <setjmp.h>
#import <signal.h>

// isa -> Class: 只认注册过的类, 绝不解引用不可信指针(避免注入进程崩溃)。
// 试 原值 + 常见 non-pointer isa 掩码(arm64 / arm64e-PAC), 命中类表才算数。
static Class dh_class_from_isa(uint64_t isa) {
    if (isa == 0) return NULL;
    unsigned int n = 0;
    Class *list = objc_copyClassList(&n);
    if (!list) return NULL;
    uint64_t cands[3] = { isa, isa & 0x0000000ffffffff8ULL, isa & 0x00007ffffffffff8ULL };
    Class found = NULL;
    for (int c = 0; c < 3 && !found; c++) {
        Class cand = (__bridge Class)(void *)(uintptr_t)cands[c];
        for (unsigned int i = 0; i < n; i++) {
            if (list[i] == cand) { found = cand; break; }
        }
    }
    free(list);
    return found;
}

// objc_resolve_imp —— selector(+class 名 或 object 地址) -> 当前运行时 IMP。
// 破 ObjC 动态派发死结: setRawT: 静态反汇编只到 objc_msgSend 的 `br x16` 就断,
// 注入进程可直接问 runtime 拿当前 IMP,再喂 disassemble_function 反汇编当前执行入口。
static NSDictionary *tool_objc_resolve_imp(NSDictionary *args) {
    NSString *sel = [args[@"selector"] isKindOfClass:NSString.class] ? args[@"selector"] : nil;
    if (sel.length == 0) return tool_err(@"missing 'selector'");
    NSString *className = [args[@"class"]  isKindOfClass:NSString.class] ? args[@"class"]  : nil;
    NSString *objStr    = [args[@"object"] isKindOfClass:NSString.class] ? args[@"object"] : nil;
    NSString *mtype     = [args[@"method_type"] isKindOfClass:NSString.class] ? args[@"method_type"] : @"instance";
    if (!className && !objStr) return tool_err(@"provide 'class' (name) or 'object' (address)");

    SEL selector = NSSelectorFromString(sel);

    // 1) 定位类
    Class cls = NULL;
    NSString *classSource = nil;
    if (objStr) {
        uint64_t objAddr = strtoull(objStr.UTF8String, NULL, 0);
        uint8_t isaBuf[8] = {0};
        int got = analysis_read_memory(objAddr, 8, isaBuf, sizeof(isaBuf));
        if (got != 8) return tool_err([NSString stringWithFormat:@"object address not readable: 0x%llx", objAddr]);
        uint64_t isa = 0; memcpy(&isa, isaBuf, sizeof(isa));
        cls = dh_class_from_isa(isa);
        if (!cls) return tool_err([NSString stringWithFormat:
            @"0x%llx isa=0x%llx 未解析到已注册类(坏对象/tagged pointer)", objAddr, isa]);
        classSource = [NSString stringWithFormat:@"object 0x%llx", objAddr];
    } else {
        cls = objc_getClass(className.UTF8String);
        if (!cls) return tool_err([NSString stringWithFormat:@"class not found: %@", className]);
        classSource = className;
    }

    // 2) instance/class/auto —— 类方法查元类
    BOOL wantClass = [mtype isEqualToString:@"class"];
    BOOL wantAuto  = [mtype isEqualToString:@"auto"];
    Class lookupCls = wantClass ? object_getClass((id)cls) : cls;
    NSString *resolvedType = wantClass ? @"class" : @"instance";
    Method m = class_getInstanceMethod(lookupCls, selector);
    if (!m && wantAuto) {
        m = class_getInstanceMethod(cls, selector);
        if (m) { resolvedType = @"instance"; lookupCls = cls; }
        else {
            lookupCls = object_getClass((id)cls);
            m = class_getInstanceMethod(lookupCls, selector);
            if (m) resolvedType = @"class";
        }
    }
    if (!m) return tool_ok(@{
        @"selector": sel, @"class": @(class_getName(cls)),
        @"class_source": classSource, @"method_type": resolvedType, @"found": @NO,
    });

    IMP imp = method_getImplementation(m);
    uint64_t rawImp = (uint64_t)(uintptr_t)imp;
    uint64_t normalizedImp = rawImp;
    const char *typeEnc = method_getTypeEncoding(m);

    // 3) 声明类(方法可能继承自父类)
    Class declaring = lookupCls;
    Class sup = class_getSuperclass(declaring);
    while (sup && class_getInstanceMethod(sup, selector) == m) {
        declaring = sup; sup = class_getSuperclass(declaring);
    }

    // 4) 当前 IMP 的符号与归属。先做 PAC 归一化，避免带签名指针被 dladdr 误判。
    char symbuf[512] = {0}, imgbuf[256] = {0}; uint64_t off = 0;
    analysis_symbolicate(rawImp, symbuf, sizeof(symbuf), &off,
                         imgbuf, sizeof(imgbuf), &normalizedImp);
    Dl_info info; memset(&info, 0, sizeof(info));
    NSString *symbol = nil, *image = nil;
    if (dladdr((const void *)(uintptr_t)normalizedImp, &info) && info.dli_fname) {
        image = imgbuf[0] ? @(imgbuf) : @(info.dli_fname);
        if (symbuf[0]) symbol = @(symbuf);
    }

    NSMutableDictionary *out = [@{
        @"selector": sel,
        @"class": @(class_getName(cls)),
        @"class_source": classSource,
        @"method_type": resolvedType,
        @"resolving_class": @(class_getName(declaring)),
        @"imp": [NSString stringWithFormat:@"0x%llx", normalizedImp],
        @"current_imp": [NSString stringWithFormat:@"0x%llx", normalizedImp],
        @"raw_imp": [NSString stringWithFormat:@"0x%llx", rawImp],
        @"pointer_normalized": (normalizedImp != rawImp) ? @YES : @NO,
        @"imp_semantics": @"current_runtime_implementation",
        @"original_imp_known": @NO,
        @"type_encoding": typeEnc ? @(typeEnc) : @"",
        @"found": @YES,
    } mutableCopy];
    if (image)  { out[@"image"] = image; out[@"owner_image"] = image; }
    if (symbol) {
        out[@"symbol"] = symbol;
        out[@"symbol_display"] = [NSString stringWithFormat:@"%@+0x%llx", symbol, off];
    }
    out[@"note"] = @"current_imp may already be swizzled by another plugin; this tool does not claim to recover the pre-swizzle implementation";
    return tool_ok(out);
}

// objc_dump_ivars —— 直接读实例的 ivar 表（含 @encode 类型），用于「属性 getter 全 0 命中」的对象。
// 为什么需要它: 很多 SDK 的 singleton 在内部直接读 ivar 而不走 ObjC getter，
// hook getter 会 0 命中，而逐个 object_inspect 又要求先知道字段名。
// 这里按 class_getInstanceVariable 遍历整个继承链，把 NSData/NSString/NSNumber 反引用成可读值。
static NSDictionary *tool_objc_dump_ivars(NSDictionary *args) {
    NSString *className = [args[@"class"] isKindOfClass:NSString.class] ? args[@"class"] : nil;
    NSString *objStr    = [args[@"object"] isKindOfClass:NSString.class] ? args[@"object"] : nil;
    BOOL useShared      = [args[@"shared"] boolValue];
    NSNumber *maxBytesN = [args[@"max_bytes"] isKindOfClass:NSNumber.class] ? args[@"max_bytes"] : nil;
    NSUInteger maxBytes = maxBytesN ? maxBytesN.unsignedIntegerValue : 128;
    if (maxBytes == 0) maxBytes = 128;
    if (maxBytes > 4096) maxBytes = 4096;

    id target = nil;
    Class cls = Nil;
    NSString *source = nil;
    if (objStr) {
        uint64_t a = strtoull(objStr.UTF8String, NULL, 0);
        if (a < 0x100000000ULL) return tool_err(@"object address looks invalid");
        target = (__bridge id)(void *)(uintptr_t)a;
        cls = object_getClass(target);
        source = [NSString stringWithFormat:@"object 0x%llx", a];
    } else {
        if (!className.length) return tool_err(@"provide 'class' (with shared:true) or 'object' (address)");
        cls = objc_getClass(className.UTF8String);
        if (!cls) return tool_err([NSString stringWithFormat:@"class not found: %@", className]);
        source = className;
        if (useShared) {
            SEL sh = NSSelectorFromString(@"sharedInstance");
            if (![cls respondsToSelector:sh]) return tool_err(@"class does not respond to +sharedInstance; pass object address instead");
            IMP imp = class_getMethodImplementation(object_getClass((id)cls), sh);
            if (!imp) return tool_err(@"+sharedInstance has no IMP");
            id (*fn)(id, SEL) = (id (*)(id, SEL))imp;
            target = fn((id)cls, sh);
            if (!target) return tool_err(@"+sharedInstance returned nil");
            cls = object_getClass(target);
        } else {
            return tool_err(@"pass object (address) or set shared:true to read the +sharedInstance object");
        }
    }

    NSMutableArray *rows = [NSMutableArray array];
    NSUInteger total = 0;
    for (Class c = cls; c && c != [NSObject class]; c = class_getSuperclass(c)) {
        unsigned int n = 0;
        Ivar *ivars = class_copyIvarList(c, &n);
        if (!ivars) continue;
        for (unsigned int i = 0; i < n; i++) {
            Ivar iv = ivars[i];
            const char *nm = ivar_getName(iv);
            const char *tp = ivar_getTypeEncoding(iv);
            ptrdiff_t off = ivar_getOffset(iv);
            NSMutableDictionary *row = [NSMutableDictionary dictionary];
            row[@"owner"] = @(class_getName(c));
            row[@"name"] = nm ? @(nm) : @"";
            row[@"type"] = tp ? @(tp) : @"";
            row[@"offset"] = @((long long)off);
            @try {
                // KVC 优先: 能走 getter/ivar 两种路径，且能正确桥接对象。
                id value = nil;
                if (nm) {
                    @try { value = [target valueForKey:@(nm)]; }
                    @catch (__unused NSException *ex) { value = nil; }
                }
                if (value) {
                    NSString *desc = nil;
                    if ([value isKindOfClass:[NSData class]]) {
                        NSData *d = value;
                        NSUInteger take = MIN(d.length, maxBytes);
                        NSData *head = take ? [d subdataWithRange:NSMakeRange(0, take)] : [NSData data];
                        desc = [NSString stringWithFormat:@"NSData(%lu) %@%@", (unsigned long)d.length,
                                DHHexFromData(head), d.length > take ? @"…" : @""];
                    } else if ([value isKindOfClass:[NSString class]]) {
                        NSString *s = value;
                        desc = [NSString stringWithFormat:@"NSString(%lu) %@", (unsigned long)s.length,
                                s.length > maxBytes ? [[s substringToIndex:maxBytes] stringByAppendingString:@"…"] : s];
                    } else if ([value isKindOfClass:[NSNumber class]] || [value isKindOfClass:[NSNull class]]) {
                        desc = [value description];
                    } else if ([value isKindOfClass:[NSArray class]] || [value isKindOfClass:[NSDictionary class]]) {
                        NSString *s = [value description];
                        desc = s.length > maxBytes ? [[s substringToIndex:maxBytes] stringByAppendingString:@"…"] : s;
                    } else {
                        desc = [NSString stringWithFormat:@"<%@ %p>", NSStringFromClass([value class]), (void *)value];
                    }
                    if (desc) row[@"value"] = desc;
                }
                // 即使 KVC 拿到 nil，也把原始指针/标量读出来，避免「字段存在但看不到」。
                uint8_t buf[8] = {0};
                if (analysis_read_memory((uint64_t)(uintptr_t)target + (uint64_t)off, 8, buf, sizeof(buf)) == 8) {
                    uint64_t raw = 0; memcpy(&raw, buf, sizeof(raw));
                    row[@"raw_u64"] = [NSString stringWithFormat:@"0x%llx", raw];
                }
            } @catch (__unused NSException *ex) {
                row[@"error"] = @"read failed";
            }
            [rows addObject:row];
            total++;
        }
        free(ivars);
    }
    return tool_ok(@{
        @"class": @(class_getName(cls)),
        @"object": [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)target],
        @"source": source,
        @"count": @(total),
        @"ivars": rows,
        @"note": @"reads the ivar table directly (works when the SDK bypasses ObjC getters); values shown via KVC when available, raw_u64 always present",
    });
}
// objc_export_data —— 把对象上某个 NSData/NSString ivar 原样落盘到已选持久目录的独立 exports/进程代，
// 供 scp 拉出来做离线分析（密钥表、pwdTable、内嵌二进制这类几十 KB 的载荷，
// 用 read_memory 分块读既慢又容易漏，落盘一次最省）。
static NSError *dh_objc_export_io_error(NSString *stage, NSString *path, int code) {
    return [NSError errorWithDomain:NSPOSIXErrorDomain code:code
        userInfo:@{NSFilePathErrorKey:path ?: @"", NSLocalizedDescriptionKey:
            [NSString stringWithFormat:@"%@: %@ (%s)", stage, path ?: @"", strerror(code)]}];
}

static BOOL dh_objc_export_directory(NSString *path, NSError **error) {
    if (mkdir(path.fileSystemRepresentation, 0700) == 0) return YES;
    int code = errno;
    struct stat st;
    // Never follow an exports/generation symlink into logs or another directory.
    if (code == EEXIST && lstat(path.fileSystemRepresentation, &st) == 0 && S_ISDIR(st.st_mode)) return YES;
    if (error) *error = dh_objc_export_io_error(@"export directory unavailable", path, code);
    return NO;
}

static NSString *dh_objc_export_path(NSString *fname, NSError **error) {
    NSDictionary *persistence = DHLogStore.shared.pipelineStats[@"persistence"];
    NSString *base = [persistence[@"directory"] isKindOfClass:NSString.class] ? persistence[@"directory"] : nil;
    NSString *generation = DHProcessGeneration();
    struct stat st;
    if (!base.length || !base.isAbsolutePath) {
        if (error) *error = dh_objc_export_io_error(@"selected persistence directory missing", base, ENOENT);
        return nil;
    }
    // Do not rediscover/fallback/recreate a disappeared logger directory.
    int status = stat(base.fileSystemRepresentation, &st);
    if (status != 0 || !S_ISDIR(st.st_mode)) {
        int code = status != 0 ? errno : ENOTDIR;
        if (error) *error = dh_objc_export_io_error(@"selected persistence directory unavailable", base, code);
        return nil;
    }
    if (!generation.length || ![[NSUUID alloc] initWithUUIDString:generation]) {
        if (error) *error = dh_objc_export_io_error(@"process generation unavailable", base, EINVAL);
        return nil;
    }
    NSString *exports = [base stringByAppendingPathComponent:@"exports"];
    NSString *directory = [exports stringByAppendingPathComponent:generation];
    if (!dh_objc_export_directory(exports, error) || !dh_objc_export_directory(directory, error)) return nil;
    return [directory stringByAppendingPathComponent:fname];
}

static BOOL dh_objc_export_write(NSData *bytes, NSString *path, NSError **error) {
    // NSDataWritingAtomic cannot express exclusive publication by itself. Keep
    // its complete-file staging, then Darwin RENAME_EXCL atomically publishes
    // that file without replacing an existing file, directory, or symlink.
    NSString *pattern = [path.stringByDeletingLastPathComponent stringByAppendingPathComponent:@".idh-export-XXXXXX"];
    char *owned = strdup(pattern.fileSystemRepresentation);
    if (!owned) {
        if (error) *error = dh_objc_export_io_error(@"export staging allocation failed", path, ENOMEM);
        return NO;
    }
    if (!mkdtemp(owned)) {
        int code = errno; free(owned);
        if (error) *error = dh_objc_export_io_error(@"export staging failed", path, code);
        return NO;
    }
    NSString *staging = [[NSFileManager defaultManager] stringWithFileSystemRepresentation:owned length:strlen(owned)];
    free(owned);
    NSString *payload = [staging stringByAppendingPathComponent:@"payload"];
    BOOL wrote = [bytes writeToFile:payload options:NSDataWritingAtomic error:error];
    if (wrote && renamex_np(payload.fileSystemRepresentation, path.fileSystemRepresentation, RENAME_EXCL) != 0) {
        int code = errno;
        if (error) *error = dh_objc_export_io_error(@"exclusive export publication failed", path, code);
        wrote = NO;
    }
    // Only this call's private mkdtemp directory is removed, never the destination.
    [[NSFileManager defaultManager] removeItemAtPath:staging error:NULL];
    return wrote;
}

static NSString *dh_objc_export_relative_path(NSString *path) {
    NSString *home = [NSHomeDirectory() stringByStandardizingPath];
    NSString *absolute = [path stringByStandardizingPath];
    NSString *prefix = [home stringByAppendingString:@"/"];
    if (!home.length || ![absolute hasPrefix:prefix]) return nil;
    NSString *relative = [absolute substringFromIndex:prefix.length];
    // Reuse the real file-resource boundary, not a second allowlist. An explicit
    // DH_LOG_DIR outside those roots still exports, but gets no fabricated URL.
    NSString *resolved = dh_files_resolve_file(relative, NULL);
    struct stat actual, downloadable;
    if (!resolved || stat(path.fileSystemRepresentation, &actual) != 0 ||
        stat(resolved.fileSystemRepresentation, &downloadable) != 0 ||
        actual.st_dev != downloadable.st_dev || actual.st_ino != downloadable.st_ino) return nil;
    return relative;
}

static NSDictionary *tool_objc_export_data(NSDictionary *args) {
    NSString *className = [args[@"class"] isKindOfClass:NSString.class] ? args[@"class"] : nil;
    NSString *objStr    = [args[@"object"] isKindOfClass:NSString.class] ? args[@"object"] : nil;
    NSString *ivarName  = [args[@"ivar"] isKindOfClass:NSString.class] ? args[@"ivar"] : nil;
    NSString *outName   = [args[@"name"] isKindOfClass:NSString.class] ? args[@"name"] : nil;
    BOOL useShared      = [args[@"shared"] boolValue];
    if (!ivarName.length) return tool_err(@"missing 'ivar'");

    id target = nil;
    Class cls = Nil;
    if (objStr) {
        uint64_t a = strtoull(objStr.UTF8String, NULL, 0);
        if (a < 0x100000000ULL) return tool_err(@"object address looks invalid");
        target = (__bridge id)(void *)(uintptr_t)a;
        cls = object_getClass(target);
    } else {
        if (!className.length) return tool_err(@"provide 'class'+shared:true or 'object'");
        cls = objc_getClass(className.UTF8String);
        if (!cls) return tool_err([NSString stringWithFormat:@"class not found: %@", className]);
        if (!useShared) return tool_err(@"pass object, or set shared:true");
        SEL sh = NSSelectorFromString(@"sharedInstance");
        if (![cls respondsToSelector:sh]) return tool_err(@"no +sharedInstance");
        IMP imp = class_getMethodImplementation(object_getClass((id)cls), sh);
        id (*fn)(id, SEL) = (id (*)(id, SEL))imp;
        target = fn((id)cls, sh);
        if (!target) return tool_err(@"+sharedInstance returned nil");
        cls = object_getClass(target);
    }

    id value = nil;
    @try { value = [target valueForKey:ivarName]; }
    @catch (NSException *ex) { return tool_err([NSString stringWithFormat:@"valueForKey failed: %@", ex.reason]); }
    if (!value) return tool_err([NSString stringWithFormat:@"%@ is nil", ivarName]);

    NSData *bytes = nil;
    if ([value isKindOfClass:[NSData class]]) bytes = value;
    else if ([value isKindOfClass:[NSString class]]) bytes = [(NSString *)value dataUsingEncoding:NSUTF8StringEncoding];
    else return tool_err([NSString stringWithFormat:@"%@ is %@, not NSData/NSString", ivarName, NSStringFromClass([value class])]);

    // lastPathComponent keeps a supplied ../ name inside this generation's exports.
    NSString *fname = [outName.length ? outName : [ivarName stringByReplacingOccurrencesOfString:@"_" withString:@""] lastPathComponent];
    const char *filenameUTF8 = fname.UTF8String;
    if (!fname.length || [@[@".", @"..", @"/"] containsObject:fname] ||
        !filenameUTF8 || strlen(filenameUTF8) != [fname lengthOfBytesUsingEncoding:NSUTF8StringEncoding])
        return tool_err(@"invalid export filename");
    if (![fname.pathExtension length]) fname = [fname stringByAppendingPathExtension:@"bin"];
    NSError *err = nil;
    NSString *path = dh_objc_export_path(fname, &err);
    if (!path || !dh_objc_export_write(bytes, path, &err))
        return tool_err([NSString stringWithFormat:@"write failed: %@", err.localizedDescription]);

    // 前 64 字节 hex 便于立刻判断内容形态
    NSUInteger headLen = MIN(bytes.length, (NSUInteger)64);
    NSData *head = [bytes subdataWithRange:NSMakeRange(0, headLen)];
    NSMutableDictionary *result = [@{
        @"class": @(class_getName(cls)),
        @"ivar": ivarName,
        @"path": path,
        @"bytes": @(bytes.length),
        @"head_hex": DHHexFromData(head),
    } mutableCopy];
    NSString *relative = dh_objc_export_relative_path(path);
    if (relative) result[@"relativePath"] = relative;
    result[@"note"] = relative
        ? @"file atomically written without overwriting under the selected persistence directory's exports/process-generation; relativePath is verified by the existing file-resource resolver"
        : @"file atomically written without overwriting under the selected persistence directory's exports/process-generation; absolute path only, no verified file-resource relativePath";
    return tool_ok(result);
}
// objc_call —— 直接调用一个 ObjC 方法并返回结果。这是逆向里最缺的一环:
// 有了它才能把「签名函数」当 oracle, 喂可控输入观察输出, 而不是靠猜输入组合。
// 只支持 NSString 参数 + 对象返回值 (覆盖签名/摘要/编码这类 facade), 不做任意类型编组。
static NSDictionary *tool_objc_call(NSDictionary *args) {
    NSString *className = [args[@"class"] isKindOfClass:NSString.class] ? args[@"class"] : nil;
    NSString *selName   = [args[@"selector"] isKindOfClass:NSString.class] ? args[@"selector"] : nil;
    BOOL isClassMethod  = [args[@"class_method"] boolValue];
    NSArray *argList    = [args[@"args"] isKindOfClass:NSArray.class] ? args[@"args"] : @[];
    NSString *objStr    = [args[@"object"] isKindOfClass:NSString.class] ? args[@"object"] : nil;
    if (!selName.length) return tool_err(@"missing 'selector'");
    if (!className.length && !objStr) return tool_err(@"provide 'class' or 'object'");
    if (argList.count > 6) return tool_err(@"at most 6 arguments supported (marshalling defines 0..6)");

    SEL sel = NSSelectorFromString(selName);
    id receiver = nil;
    Class targetCls = NULL;
    if (objStr) {
        uint64_t a = strtoull(objStr.UTF8String, NULL, 0);
        if (a < 0x100000000ULL) return tool_err(@"object address looks invalid");
        // 先安全探测 8 字节 isa 并比对已注册类表，避免过期/悬空指针直接崩宿主 App。
        uint8_t isaBuf[8] = {0};
        if (analysis_read_memory(a, 8, isaBuf, sizeof(isaBuf)) != 8) {
            return tool_err([NSString stringWithFormat:@"object address 0x%llx is not readable (expired or freed pointer)", a]);
        }
        uint64_t isa = 0;
        memcpy(&isa, isaBuf, sizeof(isa));
        targetCls = dh_class_from_isa(isa);
        if (!targetCls) {
            return tool_err([NSString stringWithFormat:
                @"object 0x%llx isa=0x%llx is not a valid live ObjC object (expired/freed pointer or tagged pointer)", a, isa]);
        }
        receiver = (__bridge id)(void *)(uintptr_t)a;
    } else {
        Class cls = objc_getClass(className.UTF8String);
        if (!cls) return tool_err([NSString stringWithFormat:@"class not found: %@", className]);
        targetCls = cls;
        receiver = (id)cls;
        if (!isClassMethod) return tool_err(@"instance call needs 'object' (address); set class_method:true for +method");
    }

    // GPBMessage 子类直接调 +alloc/+allocWithZone:/+new 或不完整 init 易触发 protobuf descriptor 崩溃；
    // 明确拦截并提示使用 +message 或已有实例。
    Class gpbBase = objc_getClass("GPBMessage");
    if (gpbBase && targetCls && [targetCls isSubclassOfClass:gpbBase]) {
        if ([selName isEqualToString:@"alloc"] ||
            [selName isEqualToString:@"allocWithZone:"] ||
            [selName isEqualToString:@"new"] ||
            [selName isEqualToString:@"init"]) {
            return tool_err([NSString stringWithFormat:
                @"refusing unsafe '%@' on GPBMessage subclass '%s' (protobuf message alloc/init without descriptor crashes host app); use +message or an existing live instance",
                selName, class_getName(targetCls)]);
        }
    }

    // instance 调用: receiver 是实例, object_getClass(实例) == 它的类 → 查实例方法正确。
    // +method 调用: receiver 是 Class, object_getClass(Class) == 元类 → 类方法正是元类上的实例方法。
    // 两个分支表达式相同是巧合而非笔误; 但写成假三元会让人以为是 bug 而改错其中一支, 所以显式分开。
    Class lookupCls = isClassMethod ? object_getClass((id)receiver) : object_getClass(receiver);
    Method m = class_getInstanceMethod(lookupCls, sel);
    if (!m) return tool_err([NSString stringWithFormat:@"selector not found: %@", selName]);
    IMP imp = method_getImplementation(m);
    if (!imp) return tool_err(@"no IMP");

    // 参数编组 (uintptr_t 槽位避免 ARC 触碰标量/指针): null / {$intptr:N} / {type:..., value/hex/base64} / 标量 NSNumber / NSString
    NSMutableArray *keep = [NSMutableArray array];
    int32_t intSlots[8] = {0};
    BOOL intSlotUsed[8] = {NO};
    uintptr_t rawArgs[8] = {0};
    unsigned int methodArgCount = method_getNumberOfArguments(m);
    for (NSUInteger i = 0; i < argList.count; i++) {
        id v = argList[i];
        if ([v isKindOfClass:[NSNull class]]) { rawArgs[i] = 0; continue; }
        if ([v isKindOfClass:[NSDictionary class]]) {
            if (v[@"$intptr"]) {
                intSlots[i] = (int32_t)[v[@"$intptr"] intValue]; intSlotUsed[i] = YES;
                rawArgs[i] = (uintptr_t)(void *)&intSlots[i]; continue;
            }
            NSString *argType = [v[@"type"] isKindOfClass:[NSString class]] ? [v[@"type"] lowercaseString] : nil;
            if (argType.length > 0) {
                id val = v[@"value"];
                if ([argType isEqualToString:@"null"] || [argType isEqualToString:@"nil"]) { rawArgs[i] = 0; continue; }
                if ([argType isEqualToString:@"int"] || [argType isEqualToString:@"i32"] || [argType isEqualToString:@"i64"]) {
                    int64_t n = [val isKindOfClass:[NSNumber class]] ? [val longLongValue] : ([val isKindOfClass:[NSString class]] ? strtoll([val UTF8String], NULL, 0) : 0);
                    rawArgs[i] = (uintptr_t)(intptr_t)n; continue;
                }
                if ([argType isEqualToString:@"uint"] || [argType isEqualToString:@"u32"] || [argType isEqualToString:@"u64"]) {
                    uint64_t n = [val isKindOfClass:[NSNumber class]] ? [val unsignedLongLongValue] : ([val isKindOfClass:[NSString class]] ? strtoull([val UTF8String], NULL, 0) : 0);
                    rawArgs[i] = (uintptr_t)n; continue;
                }
                if ([argType isEqualToString:@"bool"]) {
                    BOOL b = [val isKindOfClass:[NSNumber class]] ? [val boolValue] : ([val isKindOfClass:[NSString class]] ? [[val lowercaseString] isEqualToString:@"true"] || [val isEqualToString:@"1"] : NO);
                    rawArgs[i] = (uintptr_t)(b ? 1 : 0); continue;
                }
                if ([argType isEqualToString:@"pointer"]) {
                    uint64_t p = [val isKindOfClass:[NSString class]] ? strtoull([val UTF8String], NULL, 0) : ([val isKindOfClass:[NSNumber class]] ? [val unsignedLongLongValue] : 0);
                    rawArgs[i] = (uintptr_t)p; continue;
                }
                if ([argType isEqualToString:@"object"]) {
                    uint64_t p = [val isKindOfClass:[NSString class]] ? strtoull([val UTF8String], NULL, 0) : ([val isKindOfClass:[NSNumber class]] ? [val unsignedLongLongValue] : 0);
                    uint8_t argIsaBuf[8] = {0}; uint64_t argIsa = 0;
                    if (p < 0x100000000ULL || analysis_read_memory(p, 8, argIsaBuf, sizeof(argIsaBuf)) != 8)
                        return tool_err([NSString stringWithFormat:@"arg[%lu] object 0x%llx is not readable", (unsigned long)i, p]);
                    memcpy(&argIsa, argIsaBuf, sizeof(argIsa));
                    if (!dh_class_from_isa(argIsa))
                        return tool_err([NSString stringWithFormat:@"arg[%lu] object 0x%llx isa=0x%llx is not a valid live ObjC object", (unsigned long)i, p, argIsa]);
                    rawArgs[i] = (uintptr_t)p; continue;
                }
                if ([argType isEqualToString:@"data"]) {
                    NSData *d = [v[@"hex"] isKindOfClass:[NSString class]] ? DHDataFromHex(v[@"hex"])
                              : ([v[@"base64"] isKindOfClass:[NSString class]] ? [[NSData alloc] initWithBase64EncodedString:v[@"base64"] options:NSDataBase64DecodingIgnoreUnknownCharacters]
                              : ([val isKindOfClass:[NSString class]] ? [val dataUsingEncoding:NSUTF8StringEncoding] : nil));
                    if (!d) return tool_err([NSString stringWithFormat:@"arg[%lu] invalid data encoding (provide hex, base64, or value)", (unsigned long)i]);
                    [keep addObject:d]; rawArgs[i] = (uintptr_t)(__bridge void *)d; continue;
                }
                if ([argType isEqualToString:@"string"]) {
                    NSString *s = [val isKindOfClass:[NSString class]] ? val : ([val description] ?: @"");
                    [keep addObject:s]; rawArgs[i] = (uintptr_t)(__bridge void *)s; continue;
                }
                return tool_err([NSString stringWithFormat:@"arg[%lu] unsupported type '%@'", (unsigned long)i, argType]);
            }
        }
        if ([v isKindOfClass:[NSNumber class]] && (unsigned int)(i + 2) < methodArgCount) {
            char argEnc[32] = {0};
            method_getArgumentType(m, (unsigned int)(i + 2), argEnc, sizeof(argEnc));
            char ac = argEnc[0];
            if (ac == 'c' || ac == 'B' || ac == 's' || ac == 'i' || ac == 'l' || ac == 'q') { rawArgs[i] = (uintptr_t)(intptr_t)[v longLongValue]; continue; }
            if (ac == 'C' || ac == 'S' || ac == 'I' || ac == 'L' || ac == 'Q') { rawArgs[i] = (uintptr_t)[v unsignedLongLongValue]; continue; }
        }
        NSString *s = [v isKindOfClass:[NSString class]] ? v : [v description];
        [keep addObject:s];
        rawArgs[i] = (uintptr_t)(__bridge void *)s;
    }

    char retEnc[32] = {0};
    method_getReturnType(m, retEnc, sizeof(retEnc));
    char rc = retEnc[0];

    id result = nil;
    NSMutableDictionary *out = [@{
        @"class": className ?: @(class_getName(targetCls)),
        @"selector": selName,
        @"class_method": isClassMethod ? @YES : @NO,
        @"arg_count": @(argList.count),
    } mutableCopy];

#define DH_CALL_RAW_IMP(RET_T, ASSIGN) do { \
    switch (argList.count) { \
        case 0: ASSIGN ((RET_T (*)(id, SEL))imp)(receiver, sel); break; \
        case 1: ASSIGN ((RET_T (*)(id, SEL, uintptr_t))imp)(receiver, sel, rawArgs[0]); break; \
        case 2: ASSIGN ((RET_T (*)(id, SEL, uintptr_t, uintptr_t))imp)(receiver, sel, rawArgs[0], rawArgs[1]); break; \
        case 3: ASSIGN ((RET_T (*)(id, SEL, uintptr_t, uintptr_t, uintptr_t))imp)(receiver, sel, rawArgs[0], rawArgs[1], rawArgs[2]); break; \
        case 4: ASSIGN ((RET_T (*)(id, SEL, uintptr_t, uintptr_t, uintptr_t, uintptr_t))imp)(receiver, sel, rawArgs[0], rawArgs[1], rawArgs[2], rawArgs[3]); break; \
        case 5: ASSIGN ((RET_T (*)(id, SEL, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))imp)(receiver, sel, rawArgs[0], rawArgs[1], rawArgs[2], rawArgs[3], rawArgs[4]); break; \
        case 6: ASSIGN ((RET_T (*)(id, SEL, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))imp)(receiver, sel, rawArgs[0], rawArgs[1], rawArgs[2], rawArgs[3], rawArgs[4], rawArgs[5]); break; \
        default: return tool_err(@"argument count not supported"); \
    } \
} while (0)

    if (rc != '@' && rc != '#') {
        if (rc == 'f' || rc == 'd') {
            double rv = 0;
            @try { DH_CALL_RAW_IMP(double, rv =); } @catch (NSException *ex) { return tool_err([NSString stringWithFormat:@"target raised %@: %@", ex.name, ex.reason]); }
            out[@"returned_nil"] = @NO; out[@"return_type"] = @(retEnc); out[@"result"] = @(rv); return tool_ok(out);
        }
        if (rc == 'c' || rc == 'B' || rc == 's' || rc == 'i' || rc == 'l' || rc == 'q' ||
            rc == 'C' || rc == 'S' || rc == 'I' || rc == 'L' || rc == 'Q') {
            intptr_t rv = 0;
            @try { DH_CALL_RAW_IMP(intptr_t, rv =); } @catch (NSException *ex) { return tool_err([NSString stringWithFormat:@"target raised %@: %@", ex.name, ex.reason]); }
            out[@"returned_nil"] = @NO; out[@"return_type"] = @(retEnc); out[@"result"] = @(rv); return tool_ok(out);
        }
        if (rc == 'v') {
            @try { DH_CALL_RAW_IMP(void, ); } @catch (NSException *ex) { return tool_err([NSString stringWithFormat:@"target raised %@: %@", ex.name, ex.reason]); }
            out[@"returned_nil"] = @YES; out[@"return_type"] = @(retEnc); out[@"result"] = @"(void)"; return tool_ok(out);
        }
        return tool_err([NSString stringWithFormat:@"unsupported return type '%s' (only object/void/scalar returns are marshalled)", retEnc]);
    }

    @try { DH_CALL_RAW_IMP(id, result =); } @catch (NSException *ex) {
        return tool_err([NSString stringWithFormat:@"target raised %@: %@", ex.name, ex.reason]);
    }
#undef DH_CALL_RAW_IMP

    out[@"returned_nil"] = result ? @NO : @YES;
    if (result) {
        out[@"return_class"] = NSStringFromClass([result class]);
        out[@"return_address"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)(__bridge void *)result];
        NSString *desc = nil;
        if ([result isKindOfClass:[NSString class]]) desc = result;
        else if ([result isKindOfClass:[NSData class]]) {
            NSData *d = result;
            NSUInteger take = MIN(d.length, (NSUInteger)4096);
            desc = [NSString stringWithFormat:@"NSData(%lu) %@", (unsigned long)d.length,
                    DHHexFromData([d subdataWithRange:NSMakeRange(0, take)])];
            out[@"data_length"] = @(d.length);
            out[@"bytes_address"] = [NSString stringWithFormat:@"0x%llx", (unsigned long long)(uintptr_t)d.bytes];
        } else desc = [result description];
        if (desc.length > 4096) desc = [[desc substringToIndex:4096] stringByAppendingString:@"…"];
        out[@"result"] = desc ?: @"";
    }
    // 把 int* 出参的最终值回读出来 —— 签名方法常把错误码/长度写在这里。
    NSMutableDictionary *outs = [NSMutableDictionary dictionary];
    for (NSUInteger i = 0; i < argList.count; i++) {
        if (intSlotUsed[i]) outs[[NSString stringWithFormat:@"arg%lu_int", (unsigned long)i]] = @(intSlots[i]);
    }
    if (outs.count) out[@"out_params"] = outs;
    return tool_ok(out);
}
// find_objc_methods —— 基于 ObjC runtime 的实体查询，只列类自身声明的方法。
// ---- 运行时枚举的崩溃兜底 ----
// iOS 16 上对某些 Swift 泛型类调用 class_getName() 会走进
// objc_class::installMangledNameForLazilyNamedClass → Swift demangler 的 C++ 断言 → abort()。
// 这是 C++ 层 fatal, @try/@catch 抓不住, 会直接把宿主 App 打死(实测中国移动 10086 崩溃)。
// 处理: 枚举期间临时接管 SIGABRT, 单个类炸了就跳过它继续, 保证「读运行时信息」永不杀宿主。
// 线程局部: 只有「正在做危险调用」的那个线程才被兜住; 其它线程/其它位置的 abort
// 原样交回原处理器(宿主自己的 BCE_signalExceptHandler 等), 不做全局行为劫持。
static __thread sigjmp_buf gDHObjcAbortJmp;
static __thread volatile sig_atomic_t gDHObjcAbortGuard = 0;
static struct sigaction gDHObjcPrevAbrt;
static BOOL gDHObjcPrevValid = NO;

static void dh_objc_abort_handler(int sig) {
    if (gDHObjcAbortGuard) {
        gDHObjcAbortGuard = 0;
        siglongjmp(gDHObjcAbortJmp, 1);
    }
    // 保护范围之外: 链回原处理器, 保持宿主原有行为。
    if (gDHObjcPrevValid) {
        if (gDHObjcPrevAbrt.sa_flags & SA_SIGINFO) {
            if (gDHObjcPrevAbrt.sa_sigaction) gDHObjcPrevAbrt.sa_sigaction(sig, NULL, NULL);
            return;
        }
        if (gDHObjcPrevAbrt.sa_handler == SIG_IGN) return;
        if (gDHObjcPrevAbrt.sa_handler && gDHObjcPrevAbrt.sa_handler != SIG_DFL) {
            gDHObjcPrevAbrt.sa_handler(sig);
            return;
        }
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

// 安全取类名: 失败(含 abort)返回 NULL 并置 *aborted。
static const char *dh_safe_class_getName(Class cls, int *aborted) {
    if (aborted) *aborted = 0;
    if (!cls) return NULL;
    if (sigsetjmp(gDHObjcAbortJmp, 1) != 0) {
        gDHObjcAbortGuard = 0;
        if (aborted) *aborted = 1;
        return NULL;
    }
    gDHObjcAbortGuard = 1;
    const char *cn = class_getName(cls);
    gDHObjcAbortGuard = 0;
    return cn;
}

static NSDictionary *tool_find_objc_methods(NSDictionary *args) {
    NSString *exactClass = [args[@"class"] isKindOfClass:NSString.class] ? args[@"class"] : nil;
    NSString *classQuery = [args[@"class_query"] isKindOfClass:NSString.class] ? args[@"class_query"] : nil;
    NSString *selector = [args[@"selector"] isKindOfClass:NSString.class] ? args[@"selector"] : nil;
    NSString *imageQuery = [args[@"image"] isKindOfClass:NSString.class] ? args[@"image"] : nil;
    NSString *impImageQuery = [args[@"imp_image"] isKindOfClass:NSString.class] ? args[@"imp_image"] : nil;
    NSString *match = [args[@"match"] isKindOfClass:NSString.class] ? args[@"match"] : @"contains";
    NSString *methodType = [args[@"method_type"] isKindOfClass:NSString.class] ? args[@"method_type"] : @"both";
    if (!exactClass.length && !classQuery.length && !selector.length &&
        !imageQuery.length && !impImageQuery.length)
        return tool_err(@"provide at least one filter: class, class_query, selector, image, or imp_image");
    if (![@[@"exact", @"contains", @"prefix"] containsObject:match])
        return tool_err(@"match must be exact, contains, or prefix");
    if (![@[@"instance", @"class", @"both"] containsObject:methodType])
        return tool_err(@"method_type must be instance, class, or both");

    int offset = [args[@"offset"] isKindOfClass:NSNumber.class] ? [args[@"offset"] intValue] : 0;
    int limit = [args[@"limit"] isKindOfClass:NSNumber.class] ? [args[@"limit"] intValue] : 200;
    if (offset < 0) return tool_err(@"offset must be >= 0");
    if (limit <= 0 || limit > 500) limit = 200;

    Class singleClass = Nil;
    Class *classes = NULL;
    unsigned int classCount = 0;
    BOOL ownsClasses = NO;
    if (exactClass.length) {
        singleClass = objc_getClass(exactClass.UTF8String);
        if (!singleClass) return tool_ok(@{
            @"total": @0, @"shown": @0, @"offset": @(offset), @"methods": @[],
        });
        classes = &singleClass; classCount = 1;
    } else {
        classes = objc_copyClassList(&classCount);
        ownsClasses = YES;
        if (!classes) return tool_err(@"unable to copy Objective-C class list");
    }

    NSString *classNeedle = classQuery.lowercaseString;
    const char *selectorBytes = selector.UTF8String;
    size_t selectorLength = selectorBytes ? strlen(selectorBytes) : 0;
    int selectorMatch = [match isEqualToString:@"exact"] ? 1 : ([match isEqualToString:@"prefix"] ? 2 : 0);
    NSString *imageNeedle = imageQuery.lowercaseString;
    NSString *impNeedle = impImageQuery.lowercaseString;
    NSMutableArray *rows = [NSMutableArray arrayWithCapacity:(NSUInteger)limit];
    NSInteger total = 0;
    NSUInteger scannedClasses = 0;
    NSInteger skippedLazyNames = 0;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = dh_objc_abort_handler;
    sigemptyset(&sa.sa_mask);
    BOOL abrtHooked = (sigaction(SIGABRT, &sa, &gDHObjcPrevAbrt) == 0);
    gDHObjcPrevValid = abrtHooked;

    for (unsigned int ci = 0; ci < classCount; ci++) {
        Class cls = classes[ci];
        NSString *classImage = nil;
        if (imageNeedle.length) {
            const char *cip = class_getImageName(cls);
            classImage = cip ? @(cip) : @"";
            if ([classImage.lowercaseString rangeOfString:imageNeedle].location == NSNotFound) continue;
        }
        int aborted = 0;
        NSString *className = nil;
        if (classNeedle.length) {
            const char *cn = dh_safe_class_getName(cls, &aborted);
            if (aborted) { skippedLazyNames++; continue; }
            if (!cn) continue;
            className = @(cn);
            if ([className.lowercaseString rangeOfString:classNeedle].location == NSNotFound) continue;
        }
        scannedClasses++;

        for (int kind = 0; kind < 2; kind++) {
            BOOL classMethod = (kind == 1);
            if (classMethod && [methodType isEqualToString:@"instance"]) continue;
            if (!classMethod && [methodType isEqualToString:@"class"]) continue;
            Class holder = classMethod ? object_getClass((id)cls) : cls;
            unsigned int methodCount = 0;
            Method *methods = class_copyMethodList(holder, &methodCount);
            if (!methods) continue;
            for (unsigned int mi = 0; mi < methodCount; mi++) {
                Method method = methods[mi];
                SEL sel = method_getName(method);
                const char *selBytes = sel ? sel_getName(sel) : "";
                // 先在 C 字符串上筛选；大 App 可能有数百万方法，逐条创建 NSString
                // 会在返回一页结果前产生大量临时对象（快手实测首次全局查询超过 40s）。
                if (selectorLength) {
                    if (selectorMatch == 1 && strcmp(selBytes, selectorBytes) != 0) continue;
                    if (selectorMatch == 2 && strncmp(selBytes, selectorBytes, selectorLength) != 0) continue;
                    if (selectorMatch == 0 && !strstr(selBytes, selectorBytes)) continue;
                }

                // 没有 IMP 镜像过滤时，页外匹配只计数，不做昂贵的符号化。
                if (!impNeedle.length && (total < offset || rows.count >= (NSUInteger)limit)) {
                    total++;
                    continue;
                }

                IMP imp = method_getImplementation(method);
                uint64_t rawImp = (uint64_t)(uintptr_t)imp, normalizedImp = rawImp, symoff = 0;
                char sym[512] = {0}, impImage[256] = {0};
                analysis_symbolicate(rawImp, sym, sizeof(sym), &symoff,
                                     impImage, sizeof(impImage), &normalizedImp);
                NSString *impImageName = impImage[0] ? @(impImage) : @"";
                if (impNeedle.length &&
                    [impImageName.lowercaseString rangeOfString:impNeedle].location == NSNotFound) continue;

                NSInteger idx = total++;
                if (idx < offset || rows.count >= (NSUInteger)limit) continue;
                if (!className) {
                    const char *cn = dh_safe_class_getName(cls, &aborted);
                    if (aborted || !cn) { skippedLazyNames++; continue; }
                    className = @(cn);
                }
                NSString *selName = @(selBytes);
                if (!classImage) {
                    const char *cip = class_getImageName(cls);
                    classImage = cip ? @(cip) : @"";
                }
                const char *enc = method_getTypeEncoding(method);
                NSString *classBase = classImage.lastPathComponent ?: @"";
                BOOL outside = classBase.length && impImageName.length &&
                               ![classBase isEqualToString:impImageName];
                NSMutableDictionary *row = [@{
                    @"class": className,
                    @"selector": selName,
                    @"method_type": classMethod ? @"class" : @"instance",
                    @"type_encoding": enc ? @(enc) : @"",
                    @"current_imp": [NSString stringWithFormat:@"0x%llx", normalizedImp],
                    @"raw_imp": [NSString stringWithFormat:@"0x%llx", rawImp],
                    @"pointer_normalized": normalizedImp != rawImp ? @YES : @NO,
                    @"class_image": classImage.length ? (id)classImage : (id)[NSNull null],
                    @"imp_image": impImageName.length ? (id)impImageName : (id)[NSNull null],
                    @"imp_outside_class_image": outside ? @YES : @NO,
                    @"declared": @YES,
                } mutableCopy];
                if (sym[0]) {
                    row[@"symbol"] = @(sym);
                    row[@"symbol_display"] = [NSString stringWithFormat:@"%s+0x%llx", sym, symoff];
                }
                [rows addObject:row];
            }
            free(methods);
        }
    }
    if (abrtHooked) { sigaction(SIGABRT, &gDHObjcPrevAbrt, NULL); gDHObjcPrevValid = NO; }
    if (ownsClasses) free(classes);
    return tool_ok(@{
        @"total": @(total), @"offset": @(offset), @"shown": @(rows.count),
        @"scanned_classes": @(scannedClasses),
        @"skipped_lazy_names": @(skippedLazyNames),
        @"methods": rows,
        @"note": @"runtime-declared methods only; imp_outside_class_image is an observation, not proof of swizzling",
    });
}

// 经典 hexdump 格式 (地址 / 16 字节 hex / ASCII)

NSDictionary *DHCapabilityObjcExecute(NSString *name, NSDictionary *args) {
    if ([name isEqualToString:@"objc_resolve_imp"]) return tool_objc_resolve_imp(args);
    if ([name isEqualToString:@"objc_dump_ivars"]) return tool_objc_dump_ivars(args);
    if ([name isEqualToString:@"objc_call"]) return tool_objc_call(args);
    if ([name isEqualToString:@"objc_export_data"]) return tool_objc_export_data(args);
    if ([name isEqualToString:@"find_objc_methods"]) return tool_find_objc_methods(args);
    return nil;
}
