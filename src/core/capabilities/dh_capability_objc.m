// objc domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "analysis.h"
#import "dh_symtab.h"
#import "dh_event.h"
#import "dh_files.h"
#import "dh_thunk.h"
#import "dh_objc_ext.h"
#import "log_store.h"
#include <string.h>
#include <math.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dlfcn.h>
#include <mach-o/dyld.h>
#import <objc/runtime.h>
#import <objc/message.h>
#import <setjmp.h>
#import <signal.h>

// isa -> Class: 复用 dh_objc_ext 的 O(1) 无 objc_copyClassList 安全校验，避免触发 Swift realizeAllClasses 崩溃。
static Class dh_class_from_object_addr(uint64_t objAddr, uint64_t *isaOut) {
    return dh_objc_validate_live_object(objAddr, isaOut);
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
        uint64_t isa = 0;
        cls = dh_class_from_object_addr(objAddr, &isa);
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

    uint64_t origImp = dh_thunk_original_imp_for_method(m);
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
        @"original_imp_known": origImp ? @YES : @NO,
        @"hooked_by_idh": origImp ? @YES : @NO,
        @"type_encoding": typeEnc ? @(typeEnc) : @"",
        @"found": @YES,
    } mutableCopy];
    if (origImp) out[@"original_imp"] = [NSString stringWithFormat:@"0x%llx", origImp];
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
        if ([objStr hasPrefix:@"h_"]) {
            NSString *herr = nil;
            target = dh_objc_handle_resolve(objStr, &herr);
            if (!target) return tool_err(herr ?: @"handle not found or expired");
            cls = object_getClass(target);
            source = [NSString stringWithFormat:@"handle %@", objStr];
        } else {
            uint64_t a = strtoull(objStr.UTF8String, NULL, 0);
            if (a < 0x100000000ULL) return tool_err(@"object address looks invalid");
            uint64_t isa = 0;
            cls = dh_objc_validate_live_object(a, &isa);
            if (!cls) {
                return tool_err([NSString stringWithFormat:
                    @"object 0x%llx isa=0x%llx is not a valid live ObjC object (expired/freed pointer or tagged pointer)", a, isa]);
            }
            target = (__bridge id)(void *)(uintptr_t)a;
            source = [NSString stringWithFormat:@"object 0x%llx", a];
        }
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
        if ([objStr hasPrefix:@"h_"]) {
            NSString *herr = nil;
            target = dh_objc_handle_resolve(objStr, &herr);
            if (!target) return tool_err(herr ?: @"handle not found or expired");
            cls = object_getClass(target);
        } else {
            uint64_t a = strtoull(objStr.UTF8String, NULL, 0);
            if (a < 0x100000000ULL) return tool_err(@"object address looks invalid");
            uint64_t isa = 0;
            cls = dh_objc_validate_live_object(a, &isa);
            if (!cls) {
                return tool_err([NSString stringWithFormat:
                    @"object 0x%llx isa=0x%llx is not a valid live ObjC object (expired/freed pointer or tagged pointer)", a, isa]);
            }
            target = (__bridge id)(void *)(uintptr_t)a;
        }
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
// objc_call —— 直接调用 ObjC 方法（委托 dh_objc_ext.m 的 NSInvocation + 句柄池 + 浮点/block + 占位类防护）
static NSDictionary *tool_objc_call(NSDictionary *args) {
    return dh_objc_call_execute(args);
}

static NSDictionary *tool_objc_build_gpb(NSDictionary *args) {
    return dh_objc_build_gpb_execute(args);
}

static NSDictionary *tool_find_instances(NSDictionary *args) {
    return dh_objc_find_instances_execute(args);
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

    NSString *classNeedle = classQuery.lowercaseString;
    const char *selectorBytes = selector.UTF8String;
    size_t selectorLength = selectorBytes ? strlen(selectorBytes) : 0;
    int selectorMatch = [match isEqualToString:@"exact"] ? 1 : ([match isEqualToString:@"prefix"] ? 2 : 0);
    NSString *imageNeedle = imageQuery.lowercaseString;
    NSString *impNeedle = impImageQuery.lowercaseString;

    // Enumerate classes safely via objc_copyClassNamesForImage instead of objc_copyClassList()
    // so we never trigger realizeAllClasses() -> swift_getSingletonMetadata SIGSEGV on unrelated
    // lazy Swift singleton classes in large mixed Swift/ObjC apps (e.g. TikTok).
    NSMutableArray<NSValue *> *resolvedClasses = nil;
    NSMutableArray<NSString *> *resolvedClassNames = nil;
    NSMutableArray<NSString *> *resolvedClassImages = nil;
    Class singleClass = Nil;
    NSUInteger classCount = 0;
    NSInteger skippedLazyNames = 0;

    if (exactClass.length) {
        singleClass = objc_getClass(exactClass.UTF8String);
        if (!singleClass) return tool_ok(@{
            @"total": @0, @"shown": @0, @"offset": @(offset), @"methods": @[],
        });
        classCount = 1;
    } else {
        resolvedClasses = [NSMutableArray array];
        resolvedClassNames = [NSMutableArray array];
        resolvedClassImages = [NSMutableArray array];
        NSString *bundlePath = [[NSBundle mainBundle] bundlePath] ?: @"";
        BOOL restrictToBundle = (!imageNeedle.length && !classNeedle.length && bundlePath.length > 0);
        uint32_t imgCount = _dyld_image_count();
        for (uint32_t ii = 0; ii < imgCount; ii++) {
            const char *imgPath = _dyld_get_image_name(ii);
            if (!imgPath || !imgPath[0]) continue;
            NSString *imgStr = @(imgPath);
            if (imageNeedle.length && [imgStr.lowercaseString rangeOfString:imageNeedle].location == NSNotFound) continue;
            if (restrictToBundle && ![imgStr hasPrefix:bundlePath]) continue;
            unsigned int imgClassCount = 0;
            const char **names = objc_copyClassNamesForImage(imgPath, &imgClassCount);
            if (!names) continue;
            for (unsigned int ni = 0; ni < imgClassCount; ni++) {
                const char *cn = names[ni];
                if (!cn || !cn[0]) continue;
                // Filter purely on the C string BEFORE calling objc_lookUpClass so unmatched
                // Swift classes are never realized.
                if (classNeedle.length) {
                    NSString *cnStr = @(cn);
                    if ([cnStr.lowercaseString rangeOfString:classNeedle].location == NSNotFound) continue;
                } else if (strncmp(cn, "_TtGC", 5) == 0) {
                    // Skip uninstantiated generic Swift specialization stubs during broad scans
                    // (calling objc_lookUpClass on them can trigger lazy metadata initialization).
                    skippedLazyNames++;
                    continue;
                }
                Class c = objc_lookUpClass(cn);
                if (!c) { skippedLazyNames++; continue; }
                [resolvedClasses addObject:[NSValue valueWithPointer:(__bridge const void *)c]];
                [resolvedClassNames addObject:@(cn)];
                [resolvedClassImages addObject:imgStr];
            }
            free(names);
        }
        classCount = resolvedClasses.count;
    }

    NSMutableArray *rows = [NSMutableArray arrayWithCapacity:(NSUInteger)limit];
    NSInteger total = 0;
    NSUInteger scannedClasses = 0;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = dh_objc_abort_handler;
    sigemptyset(&sa.sa_mask);
    BOOL abrtHooked = (sigaction(SIGABRT, &sa, &gDHObjcPrevAbrt) == 0);
    gDHObjcPrevValid = abrtHooked;

    for (NSUInteger ci = 0; ci < classCount; ci++) {
        Class cls = exactClass.length ? singleClass : (__bridge Class)resolvedClasses[ci].pointerValue;
        NSString *classImage = exactClass.length ? nil : resolvedClassImages[ci];
        if (exactClass.length && imageNeedle.length) {
            const char *cip = class_getImageName(cls);
            classImage = cip ? @(cip) : @"";
            if ([classImage.lowercaseString rangeOfString:imageNeedle].location == NSNotFound) continue;
        }
        int aborted = 0;
        NSString *className = exactClass.length ? nil : resolvedClassNames[ci];
        if (exactClass.length && classNeedle.length) {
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
                uint64_t origImp = dh_thunk_original_imp_for_method(method);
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
                    @"hooked_by_idh": origImp ? @YES : @NO,
                    @"declared": @YES,
                } mutableCopy];
                if (origImp) row[@"original_imp"] = [NSString stringWithFormat:@"0x%llx", origImp];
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
    if ([name isEqualToString:@"objc_build_gpb"]) return tool_objc_build_gpb(args);
    if ([name isEqualToString:@"find_instances"]) return tool_find_instances(args);
    if ([name isEqualToString:@"objc_export_data"]) return tool_objc_export_data(args);
    if ([name isEqualToString:@"find_objc_methods"]) return tool_find_objc_methods(args);
    return nil;
}
