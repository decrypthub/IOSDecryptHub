// hook_keychain.m
// Hook Security.framework 的 Keychain 访问: SecItemCopyMatching / Add / Update / Delete.
//
// Keychain 是 App 最敏感的数据落点(token / 密码 / 设备 ID / refresh token 常存这里)。
// 观测点:
//   - query 字典: kSecClass / Service / Account / AccessGroup / MatchLimit / Return*
//   - CopyMatching 返回的 data(请求 kSecReturnData 时) —— dump 出被读回的原文
//   - Add / Update 写入的 kSecValueData —— dump 出被保存的原文
//
// 边界: Secure Enclave 里的私钥不可导出, 只能观测「被拿去签名/解密」(见 hook_asymmetric),
//       这里不记私钥原文。
//
// 归类: 复用 DHCategorySystem (系统板块), 靠 algorithm 字段区分 (SecItem*)。观测粒度开关 DH_CAP_KEYCHAIN。
// 注入后才加载 Security 的情形同 hook_asymmetric, 不做安装后自检。

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <stdatomic.h>
#import "fishhook.h"
#include "dh_capture_bindings.h"
#import "hook_keychain.h"
#import "log_store.h"
#define DH_BOARD DH_DIAG_GENERAL
#import "dh_health.h"
#import "dh_capture.h"
#import "dh_dlsym_redirect.h"

// 把 CFString 常量键安全地读成 NSString 值(值可能是 NSString / NSNumber / NSData)。
static NSString *kc_str(NSDictionary *d, CFStringRef key) {
    id v = d[(__bridge NSString *)key];
    if (!v) return nil;
    if ([v isKindOfClass:[NSString class]]) return v;
    if ([v isKindOfClass:[NSNumber class]]) return [(NSNumber *)v stringValue];
    if ([v isKindOfClass:[NSData class]])   return DHHexFromData(v);
    return [v description];
}

// 概括 query / attributes 字典成一行可读描述。
static NSString *kc_summarize(CFDictionaryRef dict) {
    if (!dict) return @"(null)";
    NSDictionary *d = (__bridge NSDictionary *)dict;
    NSMutableArray *parts = [NSMutableArray array];
    NSString *cls = kc_str(d, kSecClass);        if (cls) [parts addObject:[NSString stringWithFormat:@"class=%@", cls]];
    NSString *svc = kc_str(d, kSecAttrService);  if (svc) [parts addObject:[NSString stringWithFormat:@"service=%@", svc]];
    NSString *acc = kc_str(d, kSecAttrAccount);  if (acc) [parts addObject:[NSString stringWithFormat:@"account=%@", acc]];
    NSString *grp = kc_str(d, kSecAttrAccessGroup); if (grp) [parts addObject:[NSString stringWithFormat:@"group=%@", grp]];
    NSString *lim = kc_str(d, kSecMatchLimit);   if (lim) [parts addObject:[NSString stringWithFormat:@"limit=%@", lim]];
    NSMutableArray *ret = [NSMutableArray array];
    if ([d[(__bridge NSString *)kSecReturnData] boolValue])          [ret addObject:@"Data"];
    if ([d[(__bridge NSString *)kSecReturnAttributes] boolValue])    [ret addObject:@"Attributes"];
    if ([d[(__bridge NSString *)kSecReturnRef] boolValue])           [ret addObject:@"Ref"];
    if ([d[(__bridge NSString *)kSecReturnPersistentRef] boolValue]) [ret addObject:@"PersistentRef"];
    if (ret.count) [parts addObject:[NSString stringWithFormat:@"return=%@", [ret componentsJoinedByString:@"|"]]];
    return parts.count ? [parts componentsJoinedByString:@" " ] : @"(空)";
}

// 从 Add/Update 的 attributes 里取被写入的 kSecValueData。
static NSData *kc_value_data(CFDictionaryRef dict) {
    if (!dict) return nil;
    NSDictionary *d = (__bridge NSDictionary *)dict;
    id v = d[(__bridge NSString *)kSecValueData];
    return [v isKindOfClass:[NSData class]] ? v : nil;
}

// 从 CopyMatching 的 result 里提取 data(可能是单个 CFData, 也可能是含 kSecValueData 的字典 / 数组)。
// kSecMatchLimitAll 返回数组时，合并提取所有含 data 的条目（带上限防 OOM），避免丢弃首条之后的明文。
static NSData *kc_extract_result_data(CFTypeRef result, NSUInteger *itemCountOut) {
    if (itemCountOut) *itemCountOut = 0;
    if (!result) return nil;
    CFTypeID tid = CFGetTypeID(result);
    if (tid == CFDataGetTypeID()) {
        if (itemCountOut) *itemCountOut = 1;
        return (__bridge NSData *)result;
    }
    if (tid == CFDictionaryGetTypeID()) {
        NSData *d = kc_value_data((CFDictionaryRef)result);
        if (d && itemCountOut) *itemCountOut = 1;
        return d;
    }
    if (tid == CFArrayGetTypeID()) {
        NSArray *arr = (__bridge NSArray *)result;
        NSMutableArray<NSData *> *parts = [NSMutableArray array];
        for (id item in arr) {
            if ([item isKindOfClass:[NSData class]]) {
                [parts addObject:item];
            } else if ([item isKindOfClass:[NSDictionary class]]) {
                id v = ((NSDictionary *)item)[(__bridge NSString *)kSecValueData];
                if ([v isKindOfClass:[NSData class]]) [parts addObject:v];
            }
        }
        if (itemCountOut) *itemCountOut = parts.count;
        if (parts.count == 0) return nil;
        if (parts.count == 1) return parts[0];
        NSMutableData *combined = [NSMutableData data];
        const NSUInteger maxBytes = 65536;
        for (NSUInteger idx = 0; idx < parts.count && combined.length < maxBytes; idx++) {
            NSData *part = parts[idx];
            if (idx > 0) {
                const char sep[] = "\n---\n";
                if (combined.length + sizeof(sep) - 1 <= maxBytes) [combined appendBytes:sep length:sizeof(sep) - 1];
            }
            NSUInteger remain = maxBytes - combined.length;
            NSUInteger take = MIN(part.length, remain);
            if (take > 0) [combined appendBytes:part.bytes length:take];
        }
        return combined;
    }
    return nil;
}

static void kc_log(NSString *api, NSString *summary, NSData *input, NSData *output, OSStatus st) {
    DHLogEntry *e = [DHLogEntry new];
    e.category  = DHCategoryKeychain;   // 独立 Keychain 分类 (被写入/读出的 data 明文在 output)
    e.algorithm = api;
    e.operation = (st == errSecSuccess) ? @"ok" : [NSString stringWithFormat:@"status=%d", (int)st];
    e.detail    = summary;
    e.input     = input;
    e.output    = output;
    e.timestamp = DHTimestampNow();
    e.callStack = DHCallStackFiltered();
    [[DHLogStore shared] append:e];
}

// ---------- SecItemCopyMatching ----------
static OSStatus (*orig_SecItemCopyMatching)(CFDictionaryRef, CFTypeRef *);
static _Thread_local int g_kc_internal;   // 面板/工具自己的枚举查询不记成 hook 事件（按线程隔离，不误伤并发业务线程）

static OSStatus hooked_SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result) {
    OSStatus st = orig_SecItemCopyMatching(query, result);
    if (dh_capture_operation_enabled(DH_OP_KEYCHAIN_QUERY) && g_kc_internal == 0) {
        NSUInteger matchedCount = 0;
        NSData *out = (st == errSecSuccess && result) ? kc_extract_result_data(*result, &matchedCount) : nil;
        NSString *summary = kc_summarize(query);
        if (matchedCount > 1) {
            summary = [NSString stringWithFormat:@"%@ (matched=%lu)", summary, (unsigned long)matchedCount];
        }
        kc_log(@"SecItemCopyMatching", summary, nil, out ? [out copy] : nil, st);
    }
    return st;
}

// ---------- SecItemAdd ----------
static OSStatus (*orig_SecItemAdd)(CFDictionaryRef, CFTypeRef *);
static OSStatus hooked_SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result) {
    OSStatus st = orig_SecItemAdd(attributes, result);
    if (dh_capture_operation_enabled(DH_OP_KEYCHAIN_ADD)) {
        NSData *val = kc_value_data(attributes);
        kc_log(@"SecItemAdd", kc_summarize(attributes), val ? [val copy] : nil, nil, st);
    }
    return st;
}

// ---------- SecItemUpdate ----------
static OSStatus (*orig_SecItemUpdate)(CFDictionaryRef, CFDictionaryRef);
static OSStatus hooked_SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate) {
    OSStatus st = orig_SecItemUpdate(query, attributesToUpdate);
    if (dh_capture_operation_enabled(DH_OP_KEYCHAIN_UPDATE)) {
        NSData *val = kc_value_data(attributesToUpdate);
        NSString *summary = [NSString stringWithFormat:@"%@ ⇒ %@",
                             kc_summarize(query), kc_summarize(attributesToUpdate)];
        kc_log(@"SecItemUpdate", summary, val ? [val copy] : nil, nil, st);
    }
    return st;
}

// ---------- SecItemDelete ----------
static OSStatus (*orig_SecItemDelete)(CFDictionaryRef);
static OSStatus hooked_SecItemDelete(CFDictionaryRef query) {
    OSStatus st = orig_SecItemDelete(query);
    if (dh_capture_operation_enabled(DH_OP_KEYCHAIN_DELETE)) {
        kc_log(@"SecItemDelete", kc_summarize(query), nil, nil, st);
    }
    return st;
}

void dh_install_keychain_hooks(void) {
    struct rebinding r[] = {
        {"SecItemCopyMatching", hooked_SecItemCopyMatching, (void **)&orig_SecItemCopyMatching},
        {"SecItemAdd",          hooked_SecItemAdd,          (void **)&orig_SecItemAdd},
        {"SecItemUpdate",       hooked_SecItemUpdate,       (void **)&orig_SecItemUpdate},
        {"SecItemDelete",       hooked_SecItemDelete,       (void **)&orig_SecItemDelete},
    };
    DHRebindCaptureSymbols(r, sizeof(r)/sizeof(r[0]));
    dh_dlsym_register_rebindings(r, sizeof(r)/sizeof(r[0]));
    // 同 hook_asymmetric: Security.framework 可能注入后才加载, 不做安装后自检。
}

// ============================================================
// 直接查看: 枚举本进程当前有权读到的 Keychain 条目
// ============================================================
// Hook 记录留给 App 真实调用, 否则每次刷新枚举都会在列表里多出一条 SecItemCopyMatching。
static OSStatus kc_query(CFDictionaryRef q, CFTypeRef *result) {
    g_kc_internal++;
    OSStatus st = orig_SecItemCopyMatching
        ? orig_SecItemCopyMatching(q, result)
        : SecItemCopyMatching(q, result);
    g_kc_internal--;
    return st;
}

static NSString *kc_class_short(CFTypeRef cls) {
    // daemon 回传的 class 值是等值字符串而非常量本体, 不能用 == 比指针。
    // CFEqual 不接受 NULL(不同于 isEqual: 容忍 nil), 属性表缺 class 键时会直接 SIGTRAP。
    if (!cls) return @"?";
    if (CFEqual(cls, kSecClassGenericPassword))  return @"genp";
    if (CFEqual(cls, kSecClassInternetPassword)) return @"inet";
    if (CFEqual(cls, kSecClassCertificate))      return @"cert";
    if (CFEqual(cls, kSecClassKey))              return @"keys";
    if (CFEqual(cls, kSecClassIdentity))         return @"iden";
    return @"?";
}

// 单个条目的属性表 -> JSON 字典; data 单独由 kc_query 按 ReturnData 取回。
// class 以发起查询时的类常量为准(条目由该类查询返回, 属性表里的 class 键可能缺失)。
static NSDictionary *kc_item_dict(NSDictionary *a, NSData *data, CFTypeRef cls) {
    NSMutableDictionary *item = [NSMutableDictionary dictionary];
    item[@"class"] = kc_class_short(cls);
    for (NSString *key in @[
            (__bridge NSString *)kSecAttrService,
            (__bridge NSString *)kSecAttrAccount,
            (__bridge NSString *)kSecAttrAccessGroup,
            (__bridge NSString *)kSecAttrLabel,
            (__bridge NSString *)kSecAttrDescription,
            (__bridge NSString *)kSecAttrAccessible,
            (__bridge NSString *)kSecAttrServer,
            (__bridge NSString *)kSecAttrProtocol,
            (__bridge NSString *)kSecAttrSynchronizable]) {
        id v = a[key];
        if ([v isKindOfClass:[NSString class]] || [v isKindOfClass:[NSNumber class]])
            item[key] = v;
        else if ([v isKindOfClass:[NSDate class]])
            item[key] = @([v timeIntervalSince1970] * 1000);
    }
    if (data) {
        item[@"dataLen"] = @(data.length);
        NSData *clip = data.length > 16384 ? [data subdataWithRange:NSMakeRange(0, 16384)] : data;
        item[@"dataB64"] = [clip base64EncodedStringWithOptions:0];
        item[@"dataTruncated"] = clip.length < data.length ? @YES : @NO;
    }
    return item;
}

NSDictionary *dh_keychain_items(NSInteger limit) {
    if (limit <= 0 || limit > 500) limit = 200;
    id classes[] = {
        (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecClassInternetPassword,
        (__bridge id)kSecClassCertificate,
        (__bridge id)kSecClassKey,
        (__bridge id)kSecClassIdentity,
    };
    NSMutableArray *items = [NSMutableArray array];
    NSMutableDictionary *statuses = [NSMutableDictionary dictionary];
    for (int i = 0; i < 5 && items.count < limit; i++) {
        // 属性+数据分开查: 数据需要 kSecReturnData, 某些类一次查太多可能 errSecParam,
        // 失败就退回只查属性, 条目本身不丢。
        NSMutableDictionary *q = [@{
            (__bridge id)kSecClass:              classes[i],
            (__bridge id)kSecMatchLimit:         (__bridge id)kSecMatchLimitAll,
            (__bridge id)kSecReturnAttributes:   @YES,
            (__bridge id)kSecReturnData:         @YES,
            // 需要解锁/认证才能读的条目返回错误码, 不许在目标机上弹系统认证框。
            (__bridge id)kSecUseAuthenticationUI:(__bridge id)kSecUseAuthenticationUIFail,
        } mutableCopy];
        CFTypeRef result = NULL;
        OSStatus st = kc_query((__bridge CFDictionaryRef)q, &result);
        BOOL hasData = st == errSecSuccess;
        if (!hasData) {
            if (result) { CFRelease(result); result = NULL; }
            [q removeObjectForKey:(__bridge NSString *)kSecReturnData];
            st = kc_query((__bridge CFDictionaryRef)q, &result);
        }
        statuses[kc_class_short((__bridge CFTypeRef)classes[i])] = @(st);
        if (st != errSecSuccess || !result) {
            if (result) CFRelease(result);
            continue;
        }
        if (CFGetTypeID(result) == CFArrayGetTypeID()) {
            for (id entry in (__bridge NSArray *)result) {
                if (items.count >= (NSUInteger)limit) break;
                if (![entry isKindOfClass:[NSDictionary class]]) continue;
                NSData *data = hasData ? [entry[(__bridge NSString *)kSecValueData] isKindOfClass:[NSData class]]
                                           ? entry[(__bridge NSString *)kSecValueData] : nil
                                       : nil;
                [items addObject:kc_item_dict(entry, data, (__bridge CFTypeRef)classes[i])];
            }
        } else if (CFGetTypeID(result) == CFDictionaryGetTypeID() && items.count < (NSUInteger)limit) {
            NSDictionary *entry = (__bridge NSDictionary *)result;
            NSData *data = hasData && [entry[(__bridge NSString *)kSecValueData] isKindOfClass:[NSData class]]
                               ? entry[(__bridge NSString *)kSecValueData] : nil;
            [items addObject:kc_item_dict(entry, data, (__bridge CFTypeRef)classes[i])];
        }
        CFRelease(result);
    }
    return @{@"ok": @YES, @"items": items, @"statuses": statuses, @"count": @(items.count)};
}
