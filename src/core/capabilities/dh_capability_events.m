// events domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "log_store.h"
#import "dh_log_json.h"
#import "dh_noise.h"
#import "dh_event.h"
#import "dh_call_context.h"
#import "dh_capture.h"
#include <string.h>
#include <math.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dlfcn.h>
#ifndef DH_VERSION_STR
#define DH_VERSION_STR "0.0.0"
#endif

static NSInteger category_from_value(id raw) {
    if ([raw isKindOfClass:NSNumber.class]) {
        NSInteger n = [(NSNumber *)raw integerValue];
        if (n >= 0 && n < dh_log_category_count()) return n;
        return -1;
    }
    if (![raw isKindOfClass:NSString.class]) return -1;
    NSString *c = (NSString *)raw;
    if (c.length == 0 || [c isEqualToString:@"all"]) return -1;
    for (NSInteger i = 0; i < dh_log_category_count(); i++)
        if ([c isEqualToString:@(dh_log_category_name(i))]) return i;
    // 别名
    if ([c isEqualToString:@"symmetric"])  return DHCategorySymmetric;
    if ([c isEqualToString:@"asymmetric"]) return DHCategoryAsymmetric;
    if ([c isEqualToString:@"system"])     return DHCategorySystem;
    if ([c isEqualToString:@"network"])    return DHCategoryNetwork;
    if ([c isEqualToString:@"kc"])         return DHCategoryKeychain;
    return -1;
}

static NSInteger category_from_string(id c) {
    return category_from_value(c);
}

// list_keychain_items —— 直接查看: 进程内枚举本 App 当前有权读到的 Keychain 条目,
// 与 SecItem* hook 记录互补: hook 记的是 App 每次调用的行为, 这里给的是此刻的清单。
// 事件是否通过「增量过滤」(output_hex/output_len/thread_id/时间窗/stack_contains)。
// 复用于 query_events 与 correlate_request。传入的过滤值缺省(nil/0)即不约束该项。
static BOOL event_passes_extra(DHLogEntry *e,
                               NSString *outHexEq, NSString *outHexPrefix, NSNumber *outLen,
                               NSNumber *tid, uint64_t sinceMs, uint64_t untilMs, NSString *stackHas) {
    if (outLen && e.output.length != outLen.unsignedIntegerValue) return NO;
    if (tid && e.threadId != tid.unsignedLongLongValue) return NO;
    if (sinceMs && e.timestampMs < sinceMs) return NO;
    if (untilMs && e.timestampMs > untilMs) return NO;
    if (stackHas.length && [e.callStack rangeOfString:stackHas].location == NSNotFound) return NO;
    if (outHexEq.length || outHexPrefix.length) {
        NSString *oh = e.output.length ? [DHHexFromData(e.output) lowercaseString] : @"";
        if (outHexEq.length && ![oh isEqualToString:[outHexEq lowercaseString]]) return NO;
        if (outHexPrefix.length && ![oh hasPrefix:[outHexPrefix lowercaseString]]) return NO;
    }
    return YES;
}

static BOOL event_passes_context(DHLogEntry *event, NSDictionary *args) {
    NSDictionary *keys = @{@"process_generation": @"processGeneration", @"call_id": @"callId",
        @"parent_call_id": @"parentCallId", @"hook_id": @"hookId", @"phase": @"phase",@"async_task_id":@"asyncTaskId",@"swift_task_id":@"swiftTaskId"};
    for (NSString *key in keys) {
        id value = args[key];
        if (value && (![value isKindOfClass:NSString.class] || ![value isEqual:event.eventContext[keys[key]]])) return NO;
    }
    if ([args[@"exclude_main_thread"] isKindOfClass:NSNumber.class] && [args[@"exclude_main_thread"] boolValue]) {
        if ([event.eventContext[@"isMainThread"] boolValue]) return NO;
    }
    NSString *tFilter = [args[@"thread_name"] isKindOfClass:NSString.class] ? args[@"thread_name"] : nil;
    if (tFilter.length) {
        NSString *tname = [event.eventContext[@"threadName"] isKindOfClass:NSString.class] ? event.eventContext[@"threadName"] : @"";
        NSString *qname = [event.eventContext[@"dispatchQueue"] isKindOfClass:NSString.class] ? event.eventContext[@"dispatchQueue"] : @"";
        if ([tname rangeOfString:tFilter options:NSCaseInsensitiveSearch].location == NSNotFound &&
            [qname rangeOfString:tFilter options:NSCaseInsensitiveSearch].location == NSNotFound) return NO;
    }
    NSString *qFilter = [args[@"dispatch_queue"] isKindOfClass:NSString.class] ? args[@"dispatch_queue"] : nil;
    if (qFilter.length) {
        NSString *qname = [event.eventContext[@"dispatchQueue"] isKindOfClass:NSString.class] ? event.eventContext[@"dispatchQueue"] : @"";
        if ([qname rangeOfString:qFilter options:NSCaseInsensitiveSearch].location == NSNotFound) return NO;
    }
    return YES;
}

static NSString *dh_normalize_pool_label(NSString *raw, BOOL isMain, uint64_t tid) {
    if (isMain && !raw.length) return @"main-thread";
    NSString *t = [raw stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] ?: @"";
    if (!t.length) return tid ? [NSString stringWithFormat:@"unnamed(tid:%llu)", tid] : @"unnamed";
    NSRegularExpression *re = [NSRegularExpression regularExpressionWithPattern:@"([-_#./:])\\d+$" options:0 error:nil];
    NSString *norm = re ? [re stringByReplacingMatchesInString:t options:0 range:NSMakeRange(0, t.length) withTemplate:@"$1*"] : t;
    return norm;
}

static NSArray<NSDictionary *> *dh_summarize_event_thread_pools(NSArray<DHLogEntry *> *events) {
    NSMutableDictionary<NSString *, NSMutableDictionary *> *groups = [NSMutableDictionary dictionary];
    for (DHLogEntry *e in events) {
        BOOL isMain = [e.eventContext[@"isMainThread"] boolValue];
        NSString *tname = [e.eventContext[@"threadName"] isKindOfClass:NSString.class] ? e.eventContext[@"threadName"] : @"";
        NSString *qname = [e.eventContext[@"dispatchQueue"] isKindOfClass:NSString.class] ? e.eventContext[@"dispatchQueue"] : @"";
        NSString *primary = qname.length ? qname : tname;
        NSString *pool = dh_normalize_pool_label(primary, isMain, e.threadId);
        NSMutableDictionary *g = groups[pool];
        if (!g) {
            g = [@{@"pool": pool, @"count": @0, @"mainThreadCount": @0,
                   @"tids": [NSMutableSet set], @"queues": [NSMutableSet set], @"threads": [NSMutableSet set]} mutableCopy];
            groups[pool] = g;
        }
        g[@"count"] = @([g[@"count"] unsignedIntegerValue] + 1);
        if (isMain) g[@"mainThreadCount"] = @([g[@"mainThreadCount"] unsignedIntegerValue] + 1);
        if (e.threadId) [(NSMutableSet *)g[@"tids"] addObject:@(e.threadId)];
        if (qname.length && [(NSMutableSet *)g[@"queues"] count] < 8) [(NSMutableSet *)g[@"queues"] addObject:qname];
        if (tname.length && [(NSMutableSet *)g[@"threads"] count] < 8) [(NSMutableSet *)g[@"threads"] addObject:tname];
    }
    NSMutableArray<NSDictionary *> *rows = [NSMutableArray arrayWithCapacity:groups.count];
    for (NSString *k in groups) {
        NSDictionary *g = groups[k];
        NSMutableSet *tids = g[@"tids"];
        [rows addObject:@{
            @"pool": g[@"pool"], @"count": g[@"count"], @"mainThreadCount": g[@"mainThreadCount"],
            @"uniqueThreadIds": @(tids.count),
            @"sampleQueues": [(NSMutableSet *)g[@"queues"] allObjects],
            @"sampleThreads": [(NSMutableSet *)g[@"threads"] allObjects],
        }];
    }
    [rows sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        NSUInteger ca = [a[@"count"] unsignedIntegerValue], cb = [b[@"count"] unsignedIntegerValue];
        if (ca != cb) return ca > cb ? NSOrderedAscending : NSOrderedDescending;
        return [a[@"pool"] compare:b[@"pool"]];
    }];
    return rows;
}

static NSDictionary *project_event_dict(NSDictionary *src, NSArray *fields, NSNumber *detailMaxN) {
    if (!fields.count && !detailMaxN) return src;
    NSDictionary *base = src;
    if (detailMaxN) {
        NSInteger maxD = detailMaxN.integerValue;
        if (maxD < 0) maxD = 0;
        if (maxD > 65536) maxD = 65536;
        NSString *detail = [src[@"detail"] isKindOfClass:NSString.class] ? src[@"detail"] : nil;
        if (detail && detail.length > (NSUInteger)maxD) {
            NSMutableDictionary *m = [src mutableCopy];
            m[@"detail"] = maxD == 0 ? @"" : [[detail substringToIndex:(NSUInteger)maxD] stringByAppendingString:@"…"];
            m[@"detailTruncated"] = @YES;
            base = m;
        }
    }
    if (!fields.count) return base;
    NSMutableDictionary *proj = [NSMutableDictionary dictionaryWithCapacity:fields.count];
    for (id key in fields) {
        if (![key isKindOfClass:NSString.class]) continue;
        id val = base[key];
        if (val) {
            proj[key] = val;
        } else if ([key isEqualToString:@"algo"] && base[@"algorithm"]) {
            proj[@"algorithm"] = base[@"algorithm"];
        }
    }
    return proj;
}

// query_events —— 过滤检索捕获事件 (最新在前), 返回摘要 (支持 fields 投影与 detail_max_bytes 截断)
static NSDictionary *tool_query_events(NSDictionary *args) {
    NSInteger cat = category_from_string(args[@"category"]);
    NSString *q = [args[@"query"] isKindOfClass:NSString.class] ? args[@"query"] : @"";
    NSUInteger minSize = [args[@"min_size"] isKindOfClass:NSNumber.class] ? [args[@"min_size"] unsignedIntegerValue] : 0;
    NSUInteger maxSize = [args[@"max_size"] isKindOfClass:NSNumber.class] ? [args[@"max_size"] unsignedIntegerValue] : 0;
    uint64_t since = [args[@"since_seq"] isKindOfClass:NSNumber.class] ? [args[@"since_seq"] unsignedLongLongValue] : 0;
    if (!since && [args[@"after"] isKindOfClass:NSNumber.class]) {
        since = [args[@"after"] unsignedLongLongValue];
    }
    uint64_t before = [args[@"before_seq"] isKindOfClass:NSNumber.class] ? [args[@"before_seq"] unsignedLongLongValue] : 0;
    if (!before && [args[@"before"] isKindOfClass:NSNumber.class]) {
        before = [args[@"before"] unsignedLongLongValue];
    }
    NSInteger offset = [args[@"offset"] isKindOfClass:NSNumber.class] ? [args[@"offset"] integerValue] : 0;
    if (offset < 0) offset = 0;
    NSInteger limit = [args[@"limit"] isKindOfClass:NSNumber.class] ? [args[@"limit"] integerValue] : 100;
    if (limit <= 0 || limit > 1000) limit = 100;

    // 增量过滤参数 (Batch 1) + 投影/截断参数
    NSString *outHexEq   = [args[@"output_hex"] isKindOfClass:NSString.class] ? args[@"output_hex"] : nil;
    NSString *outHexPre  = [args[@"output_hex_prefix"] isKindOfClass:NSString.class] ? args[@"output_hex_prefix"] : nil;
    NSNumber *outLen     = [args[@"output_len"] isKindOfClass:NSNumber.class] ? args[@"output_len"] : nil;
    NSNumber *tid        = [args[@"thread_id"] isKindOfClass:NSNumber.class] ? args[@"thread_id"] : nil;
    uint64_t sinceMs     = [args[@"since_ts_ms"] isKindOfClass:NSNumber.class] ? [args[@"since_ts_ms"] unsignedLongLongValue] : 0;
    uint64_t untilMs     = [args[@"until_ts_ms"] isKindOfClass:NSNumber.class] ? [args[@"until_ts_ms"] unsignedLongLongValue] : 0;
    NSString *stackHas   = [args[@"stack_contains"] isKindOfClass:NSString.class] ? args[@"stack_contains"] : nil;
    NSArray *fields      = [args[@"fields"] isKindOfClass:NSArray.class] ? args[@"fields"] : nil;
    NSNumber *detailMaxN = [args[@"detail_max_bytes"] isKindOfClass:NSNumber.class] ? args[@"detail_max_bytes"] : nil;

    NSArray *src = [[DHLogStore shared] snapshotMatching:q category:cat minInputSize:minSize maxInputSize:maxSize];
    NSMutableArray *out = [NSMutableArray array];
    BOOL wantPools = [args[@"group_by_thread"] isKindOfClass:NSNumber.class] && [args[@"group_by_thread"] boolValue];
    NSMutableArray<DHLogEntry *> *matchedEntries = wantPools ? [NSMutableArray array] : nil;
    NSUInteger matched = 0;
    uint64_t oldestReturned = 0;
    uint64_t newestReturned = 0;
    for (NSInteger i = (NSInteger)src.count - 1; i >= 0; i--) {
        DHLogEntry *e = src[i];
        if (since && e.seq <= since) continue;
        if (before && e.seq >= before) continue;
        if (!event_passes_context(e, args)) continue;
        if (!event_passes_extra(e, outHexEq, outHexPre, outLen, tid, sinceMs, untilMs, stackHas)) continue;
        matched++;
        if (matchedEntries) [matchedEntries addObject:e];
        if ((NSInteger)matched <= offset) continue;
        if ((NSInteger)out.count < limit) {
            if (!newestReturned) newestReturned = e.seq;
            oldestReturned = e.seq;
            [out addObject:project_event_dict(dh_log_entry_summary(e), fields, detailMaxN)];
        }
    }
    NSMutableDictionary *res = [@{
        @"count": @(out.count),
        @"matched": @(matched),
        @"offset": @(offset),
        @"has_more": @((NSUInteger)(offset + (NSInteger)out.count) < matched),
        @"events": out,
    } mutableCopy];
    if (matchedEntries) res[@"thread_pools"] = dh_summarize_event_thread_pools(matchedEntries);
    if (oldestReturned) res[@"next_before_seq"] = @(oldestReturned);
    if (newestReturned) res[@"latest_seq"] = @(newestReturned);
    return tool_ok(res);
}

// wait_events —— 服务端阻塞等待，直到出现匹配事件或超时，一次返回。
//
// 为什么需要: 客户端轮询的代价不只是往返延迟。目标 App 常常要几秒才发一次请求，
// 按 50ms 轮询就是几十次请求；更糟的是轮询间隔里的命中可能被下一次 clear_events
// 冲掉，或者拿到上一轮的旧事件 —— 排查时表现为「事件看起来没产生」。
//
// 语义:
//   - since_seq 是游标。不传则用「当前最新 seq」，即只等调用之后产生的事件，
//     不会把历史事件当成本次命中。
//   - 命中即返回（不等满 timeoutMs）。返回里的 next_seq 可直接用作下次的 since_seq。
//   - 超时返回 ok 但 timeout:true，events 为空。这是正常结果，不是错误。
//   - 轮询间隔 40ms：比客户端轮询密，但每次只是内存快照，不开连接。
static NSDictionary *tool_wait_events(NSDictionary *args) {
    NSInteger cat = category_from_string(args[@"category"]);
    NSString *q = [args[@"query"] isKindOfClass:NSString.class] ? args[@"query"] : @"";
    NSUInteger minSize = [args[@"min_size"] isKindOfClass:NSNumber.class] ? [args[@"min_size"] unsignedIntegerValue] : 0;
    NSUInteger maxSize = [args[@"max_size"] isKindOfClass:NSNumber.class] ? [args[@"max_size"] unsignedIntegerValue] : 0;
    NSInteger limit = [args[@"limit"] isKindOfClass:NSNumber.class] ? [args[@"limit"] integerValue] : 20;
    if (limit <= 0 || limit > 200) limit = 20;

    NSString *outHexEq  = [args[@"output_hex"] isKindOfClass:NSString.class] ? args[@"output_hex"] : nil;
    NSString *outHexPre = [args[@"output_hex_prefix"] isKindOfClass:NSString.class] ? args[@"output_hex_prefix"] : nil;
    NSNumber *outLen    = [args[@"output_len"] isKindOfClass:NSNumber.class] ? args[@"output_len"] : nil;
    NSNumber *tid       = [args[@"thread_id"] isKindOfClass:NSNumber.class] ? args[@"thread_id"] : nil;
    NSString *stackHas  = [args[@"stack_contains"] isKindOfClass:NSString.class] ? args[@"stack_contains"] : nil;
    NSString *op        = [args[@"operation"] isKindOfClass:NSString.class] ? args[@"operation"] : nil;

    // 超时上限必须**低于客户端超时**, 否则工具正常工作却表现为失败:
    // 服务端还在等, 客户端已经报 timed out, 请求也没被取消, 服务端仍占着连接。
    // 设备客户端传输预算约15秒，长轮询必须在该边界内返回。
    // 所以取 12000ms, 留 3s 给传输和客户端处理。
    NSInteger timeoutMs = [args[@"timeout_ms"] isKindOfClass:NSNumber.class] ? [args[@"timeout_ms"] integerValue] : 5000;
    if (timeoutMs < 0) timeoutMs = 0;
    if (timeoutMs > 12000) timeoutMs = 12000;

    DHLogStore *store = [DHLogStore shared];
    uint64_t since = [args[@"since_seq"] isKindOfClass:NSNumber.class]
                   ? [args[@"since_seq"] unsignedLongLongValue] : 0;
    BOOL autoSince = (since == 0);
    NSDate *startedAt = [NSDate date];
    if (autoSince) {
        // 取当前最新 seq 作为游标: 只等「调用之后」产生的事件。
        NSArray *cur = [store snapshotMatching:nil category:-1 minInputSize:0 maxInputSize:0];
        since = cur.count ? ((DHLogEntry *)cur.lastObject).seq : 0;
    }

    // 采集被暂停时新事件不可能产生, 必然烧满整个 timeout 才返回空 ——
    // 那正是这个工具要消灭的「事件看起来没产生」。直接给带原因的快速失败。
    if (store.paused) {
        return tool_ok(@{
            @"count": @0, @"timeout": @NO, @"events": @[],
            @"since_seq": @(since), @"next_seq": @(since), @"waited_ms": @0,
            @"error": @"capture is paused (set_pause) — no new events can be recorded; resume it first",
        });
    }

    NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:(timeoutMs / 1000.0)];
    NSArray *found = @[];
    uint64_t scannedMax = since;   // 扫到哪: 包含被过滤器排除的事件
    uint64_t returnedMax = since;  // 返回了哪: 只含真正命中并返回的事件
    while (1) {
        // 每轮必须有 autoreleasepool。25Hz × 12s = 300 轮, 每轮 snapshotMatching
        // 返回最多上万条并对关键词做 lowercaseString —— 不放进 pool 会全堆在
        // 函数返回时才释放, 在 2-3GB 设备上是几十 MB 的峰值。
        @autoreleasepool {
            NSArray *src = [store snapshotMatching:q category:cat minInputSize:minSize maxInputSize:maxSize];
            NSMutableArray *hit = [NSMutableArray array];
            for (DHLogEntry *e in src) {
                if (e.seq <= since) continue;
                if (e.seq > scannedMax) scannedMax = e.seq;
                if (op && ![e.operation isEqualToString:op]) continue;
                if (!event_passes_context(e, args)) continue;
                if (!event_passes_extra(e, outHexEq, outHexPre, outLen, tid, 0, 0, stackHas)) continue;
                [hit addObject:e];
                if (e.seq > returnedMax) returnedMax = e.seq;
                if ((NSInteger)hit.count >= limit) break;
            }
            if (hit.count) { found = hit; break; }
        }
        if ([deadline timeIntervalSinceNow] <= 0) break;
        // 40ms 一轮: 目标命中通常在毫秒级, 再密就是空转; 再疏会明显增加检测延迟。
        usleep(40 * 1000);
    }

    NSMutableArray *out = [NSMutableArray array];
    for (DHLogEntry *e in found) [out addObject:dh_log_entry_summary(e)];
    NSInteger waitedMs = (NSInteger)(-[startedAt timeIntervalSinceNow] * 1000.0);
    BOOL timedOut = (out.count == 0 && [deadline timeIntervalSinceNow] <= 0);
    return tool_ok(@{
        @"count":   @(out.count),
        @"timeout": @(timedOut),
        @"events":  out,
        @"since_seq": @(since),
        // 两个游标语义不同, 别混用:
        //   next_seq     = 已**返回**的最大 seq, 安全用于「继续等同一过滤器」;
        //   scanned_seq  = 已**判断过**的最大 seq, 包含被 operation/其它过滤器排除的。
        // 换过滤器时用 next_seq(否则会漏掉两个窗口之间只有新过滤器才匹配的事件);
        // 只想跳过已看过的时间段、不关心漏不漏时用 scanned_seq。
        @"next_seq":    @(returnedMax),
        @"scanned_seq": @(scannedMax),
        @"waited_ms":   @(waitedMs),
    });
}

// correlate_request —— 以一次 net 请求为锚, 聚合时间窗内 crypto/sys 事件, 并按 X-Validator 反查命中。
// 把「AES→Hash→设 Header→发包」串成一次请求, match 块给 AI「命中即闭合」的自动化验收。
static NSDictionary *tool_correlate_request(NSDictionary *args) {
    NSNumber *netSeqN = args[@"net_seq"];
    if (![netSeqN isKindOfClass:NSNumber.class]) return tool_err(@"missing 'net_seq'");
    DHLogEntry *anchor = [[DHLogStore shared] entryWithSeq:(uint64_t)netSeqN.unsignedLongLongValue];
    if (!anchor) return tool_err([NSString stringWithFormat:@"no event with seq %@", netSeqN]);
    if (anchor.timestampMs == 0) return tool_err(@"anchor is a legacy event without timestampMs — re-capture after 1.14.0");

    uint64_t windowMs = [args[@"window_ms"] isKindOfClass:NSNumber.class] ? [args[@"window_ms"] unsignedLongLongValue] : 300;
    BOOL sameThread = [args[@"same_thread_only"] isKindOfClass:NSNumber.class] ? [args[@"same_thread_only"] boolValue] : NO;
    NSInteger eventLimit = [args[@"limit"] isKindOfClass:NSNumber.class] ? [args[@"limit"] integerValue] : 100;
    if (eventLimit < 0) eventLimit = 0;
    if (eventLimit > 1000) eventLimit = 1000;
    BOOL onlyMatched = [args[@"only_matched"] isKindOfClass:NSNumber.class] && [args[@"only_matched"] boolValue];
    BOOL dedupe = [args[@"dedupe"] isKindOfClass:NSNumber.class] && [args[@"dedupe"] boolValue];
    NSString *groupBy = [args[@"group_by"] isKindOfClass:NSString.class] ? args[@"group_by"] : @"none";
    if (![@[@"none", @"algorithm", @"category"] containsObject:groupBy]) {
        return tool_err(@"group_by must be one of: none, algorithm, category");
    }
    NSArray *fields = [args[@"fields"] isKindOfClass:NSArray.class] ? args[@"fields"] : nil;

    // include 分类集合 (默认全部)
    NSMutableSet *allow = [NSMutableSet set];
    NSArray *inc = [args[@"include"] isKindOfClass:NSArray.class] ? args[@"include"] : nil;
    for (id s in inc) { NSInteger c = category_from_string(s); if (c >= 0) [allow addObject:@(c)]; }
    BOOL allowAll = (allow.count == 0);

    // 解析锚点请求头 + URL。detail 经 dh_net_split_detail 后是纯请求 (METHOD URL + Key: Value),
    // 旧日志的 >/< 与分段标签也会被剥掉。
    NSString *req = nil, *resp = nil, *nerr = nil;
    NSInteger st = 0;
    dh_net_split_detail(anchor.detail, &req, &resp, &nerr, &st);
    NSMutableDictionary *headers = [NSMutableDictionary dictionary];
    NSString *method = anchor.operation ?: @"";
    NSArray *lines = [(req ?: @"") componentsSeparatedByString:@"\n"];
    NSString *url = lines.count ? lines[0] : @"";
    if ([url hasPrefix:[method stringByAppendingString:@" "]]) url = [url substringFromIndex:method.length + 1];
    for (NSUInteger i = 1; i < lines.count; i++) {
        NSString *ln = lines[i];
        if ([ln hasPrefix:@"> "]) ln = [ln substringFromIndex:2];
        NSRange colon = [ln rangeOfString:@": "];
        if (colon.location == NSNotFound) continue;
        NSString *key = [ln substringToIndex:colon.location];
        if (key.length) headers[key] = [ln substringFromIndex:colon.location + 2];
    }
    // 匹配头: 指定 match_header 则只查它, 否则扫描全部请求头(任何 base64 值都试着反查)。
    // 不再把 X-Validator 写死 —— 它只是「优先展示」的兼容默认。
    NSString *matchHeader = [args[@"match_header"] isKindOfClass:NSString.class] ? args[@"match_header"] : nil;

    // 聚合时间窗事件, 同时建 输出hex -> 首个事件 索引, 并保留 >=8B 输出用于子串反查
    NSArray *all = [[DHLogStore shared] snapshotMatching:@"" category:-1 minInputSize:0 maxInputSize:0];
    NSMutableArray *events = [NSMutableArray array];
    NSMutableDictionary *outIndex = [NSMutableDictionary dictionary];   // hex -> @{seq,category,algorithm}
    NSMutableArray *candidates = [NSMutableArray array];                // @{seq,category,algorithm,hex,b64,b64url}
    for (DHLogEntry *e in all) {
        if (e.seq == anchor.seq || e.timestampMs == 0) continue;
        if (!allowAll && ![allow containsObject:@(e.category)]) continue;
        if (sameThread && e.threadId != anchor.threadId) continue;
        long long delta = (long long)e.timestampMs - (long long)anchor.timestampMs;
        if (llabs(delta) > (long long)windowMs) continue;
        NSString *oh = e.output.length ? [DHHexFromData(e.output) lowercaseString] : @"";
        NSString *catName = @(dh_log_category_name(e.category));
        [events addObject:@{
            @"seq": @(e.seq), @"category": catName,
            @"deltaMs": @(delta), @"algorithm": e.algorithm ?: @"",
            @"outLen": @(e.output.length),
            @"outputHexPreview": oh.length > 16 ? [oh substringToIndex:16] : oh,
        }];
        if (oh.length && !outIndex[oh])
            outIndex[oh] = @{@"seq": @(e.seq), @"category": catName, @"algorithm": e.algorithm ?: @""};
        if (e.category != DHCategoryNetwork && e.output.length >= 8 && e.output.length <= 4096) {
            NSString *b64 = [e.output base64EncodedStringWithOptions:0] ?: @"";
            NSString *b64Trim = [b64 stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"="]];
            NSString *b64Url = [[b64Trim stringByReplacingOccurrencesOfString:@"+" withString:@"-"]
                                stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
            [candidates addObject:@{
                @"seq": @(e.seq), @"category": catName, @"algorithm": e.algorithm ?: @"",
                @"hex": oh, @"b64": b64, @"b64Trim": b64Trim, @"b64Url": b64Url,
            }];
        }
    }
    [events sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) { return [a[@"deltaMs"] compare:b[@"deltaMs"]]; }];

    // 请求体文本副本 (最多 64KB), 用于反查表单/JSON 里的签名字段 (如 sign=<hex> 或 JSON 嵌入 base64)
    NSString *bodyText = @"";
    if (!matchHeader && anchor.input.length > 0) {
        NSUInteger bodyLen = MIN(anchor.input.length, (NSUInteger)65536);
        NSString *utf8 = [[NSString alloc] initWithBytes:anchor.input.bytes length:bodyLen encoding:NSUTF8StringEncoding];
        if (!utf8) utf8 = [[NSString alloc] initWithBytes:anchor.input.bytes length:bodyLen encoding:NSISOLatin1StringEncoding];
        if (utf8) bodyText = utf8;
    }

    // 反查 1: 整值 base64 请求头 -> hex 精确匹配 (兼容 X-Validator 等整值 base64 头)
    NSMutableArray *matches = [NSMutableArray array];
    NSMutableSet *seenMatches = [NSMutableSet set];
    NSString *validatorHex = @"";   // 兼容: anchor 仍单独给 X-Validator 的解码 hex
    for (NSString *h in headers) {
        if (matchHeader && [h caseInsensitiveCompare:matchHeader] != NSOrderedSame) continue;
        NSData *dec = [[NSData alloc] initWithBase64EncodedString:headers[h] options:0];
        if (!dec.length) continue;
        NSString *hex = [DHHexFromData(dec) lowercaseString];
        if ([h caseInsensitiveCompare:@"X-Validator"] == NSOrderedSame) validatorHex = hex;
        NSDictionary *hit = outIndex[hex];
        if (hit) {
            NSString *loc = [NSString stringWithFormat:@"header:%@", h];
            NSString *dedup = [NSString stringWithFormat:@"%@|%@", loc, hit[@"seq"]];
            [seenMatches addObject:dedup];
            [matches addObject:@{
                @"header": h, @"location": loc, @"encoding": @"header-base64",
                @"decodedHex": hex, @"matchedSeq": hit[@"seq"],
                @"matchedCategory": hit[@"category"], @"matchedAlgorithm": hit[@"algorithm"],
            }];
        }
    }

    // 反查 2: hex / base64 / base64url 子串扫描 (覆盖 JSON 头内嵌签名如 jdgs.b4/b5/b6、URL 参数、POST body 如 sign=)
    NSMutableArray *targets = [NSMutableArray array];
    for (NSString *h in headers) {
        if (matchHeader && [h caseInsensitiveCompare:matchHeader] != NSOrderedSame) continue;
        NSString *val = [headers[h] isKindOfClass:NSString.class] ? headers[h] : @"";
        if (val.length >= 12) [targets addObject:@{@"header": h, @"location": [NSString stringWithFormat:@"header:%@", h], @"text": val}];
    }
    if (!matchHeader && url.length >= 12)
        [targets addObject:@{@"header": @"<url>", @"location": @"url", @"text": url}];
    if (!matchHeader && bodyText.length >= 12)
        [targets addObject:@{@"header": @"<body>", @"location": @"body", @"text": bodyText}];

    for (NSDictionary *t in targets) {
        NSString *text = t[@"text"];
        NSString *loc = t[@"location"];
        NSString *hdr = t[@"header"];
        for (NSDictionary *c in candidates) {
            NSString *dedup = [NSString stringWithFormat:@"%@|%@", loc, c[@"seq"]];
            if ([seenMatches containsObject:dedup]) continue;
            NSString *encoding = nil;
            NSString *hex = c[@"hex"];
            NSString *b64 = c[@"b64"];
            NSString *b64Trim = c[@"b64Trim"];
            NSString *b64Url = c[@"b64Url"];
            if (hex.length >= 16 && [text rangeOfString:hex options:NSCaseInsensitiveSearch].location != NSNotFound) {
                encoding = @"hex";
            } else if (b64.length >= 12 && [text rangeOfString:b64 options:0].location != NSNotFound) {
                encoding = @"base64";
            } else if (b64Trim.length >= 12 && [text rangeOfString:b64Trim options:0].location != NSNotFound) {
                encoding = @"base64-unpadded";
            } else if (b64Url.length >= 12 && ![b64Url isEqualToString:b64Trim] &&
                       [text rangeOfString:b64Url options:0].location != NSNotFound) {
                encoding = @"base64url";
            }
            if (encoding) {
                [seenMatches addObject:dedup];
                [matches addObject:@{
                    @"header": hdr, @"location": loc, @"encoding": encoding,
                    @"decodedHex": hex, @"matchedSeq": c[@"seq"],
                    @"matchedCategory": c[@"category"], @"matchedAlgorithm": c[@"algorithm"],
                }];
            }
        }
    }
    // match 块: 兼容旧字段(X-Validator 命中优先, 否则第一个命中) + 全部命中数组 matches
    NSDictionary *primary = nil;
    NSMutableSet *matchedSeqs = [NSMutableSet set];
    for (NSDictionary *m in matches) {
        if (m[@"matchedSeq"]) [matchedSeqs addObject:m[@"matchedSeq"]];
        if (!primary && [m[@"header"] caseInsensitiveCompare:@"X-Validator"] == NSOrderedSame) primary = m;
    }
    if (!primary) primary = matches.firstObject;
    NSMutableDictionary *matchDict = [@{@"validatorOutputFound": (primary != nil) ? @YES : @NO, @"matches": matches} mutableCopy];
    if (primary) {
        matchDict[@"matchedHeader"]    = primary[@"header"];
        matchDict[@"matchedSeq"]       = primary[@"matchedSeq"];
        matchDict[@"matchedCategory"]  = primary[@"matchedCategory"];
        matchDict[@"matchedAlgorithm"] = primary[@"matchedAlgorithm"];
    }

    // 始终生成按 (category, algorithm) 的紧凑分布摘要 (Top 20)，避免大时间窗无聚合直接刷屏
    NSMutableDictionary *summaryMap = [NSMutableDictionary dictionary];
    NSMutableDictionary *groupMap = ![groupBy isEqualToString:@"none"] ? [NSMutableDictionary dictionary] : nil;
    for (NSDictionary *ev in events) {
        NSString *cat = ev[@"category"] ?: @"";
        NSString *alg = ev[@"algorithm"] ?: @"";
        NSString *sKey = [NSString stringWithFormat:@"%@|%@", cat, alg];
        NSMutableDictionary *sRow = summaryMap[sKey];
        if (!sRow) {
            sRow = [@{@"category": cat, @"algorithm": alg, @"count": @0} mutableCopy];
            summaryMap[sKey] = sRow;
        }
        sRow[@"count"] = @([sRow[@"count"] integerValue] + 1);
        if (groupMap) {
            NSString *gKey = [groupBy isEqualToString:@"category"] ? cat : (alg.length ? alg : cat);
            NSMutableDictionary *gRow = groupMap[gKey];
            long long dm = [ev[@"deltaMs"] longLongValue];
            if (!gRow) {
                gRow = [@{@"key": gKey, @"count": @0, @"minDeltaMs": @(dm), @"maxDeltaMs": @(dm),
                          @"sampleSeqs": [NSMutableArray array]} mutableCopy];
                groupMap[gKey] = gRow;
            }
            gRow[@"count"] = @([gRow[@"count"] integerValue] + 1);
            if (dm < [gRow[@"minDeltaMs"] longLongValue]) gRow[@"minDeltaMs"] = @(dm);
            if (dm > [gRow[@"maxDeltaMs"] longLongValue]) gRow[@"maxDeltaMs"] = @(dm);
            NSMutableArray *samples = gRow[@"sampleSeqs"];
            if (samples.count < 5) [samples addObject:ev[@"seq"]];
        }
    }
    NSArray *sortedSummary = [[summaryMap allValues] sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [b[@"count"] compare:a[@"count"]];
    }];
    if (sortedSummary.count > 20) sortedSummary = [sortedSummary subarrayWithRange:NSMakeRange(0, 20)];

    NSUInteger totalEvents = events.count;
    NSArray *filtered = events;
    if (onlyMatched) {
        NSMutableArray *kept = [NSMutableArray array];
        for (NSDictionary *ev in filtered) if ([matchedSeqs containsObject:ev[@"seq"]]) [kept addObject:ev];
        filtered = kept;
    }
    if (dedupe) {
        NSMutableDictionary *seenMap = [NSMutableDictionary dictionary];
        NSMutableArray *deduped = [NSMutableArray array];
        for (NSDictionary *ev in filtered) {
            NSString *dk = [NSString stringWithFormat:@"%@|%@|%@|%@",
                            ev[@"category"] ?: @"", ev[@"algorithm"] ?: @"",
                            ev[@"outLen"] ?: @0, ev[@"outputHexPreview"] ?: @""];
            NSMutableDictionary *existing = seenMap[dk];
            if (!existing) {
                NSMutableDictionary *copy = [ev mutableCopy];
                copy[@"repeatCount"] = @1;
                seenMap[dk] = copy;
                [deduped addObject:copy];
            } else {
                existing[@"repeatCount"] = @([existing[@"repeatCount"] integerValue] + 1);
                if (llabs([ev[@"deltaMs"] longLongValue]) < llabs([existing[@"deltaMs"] longLongValue])) {
                    existing[@"seq"] = ev[@"seq"];
                    existing[@"deltaMs"] = ev[@"deltaMs"];
                }
            }
        }
        filtered = deduped;
    }
    BOOL truncated = filtered.count > (NSUInteger)eventLimit;
    NSUInteger takeCount = MIN(filtered.count, (NSUInteger)eventLimit);
    NSMutableArray *outEvents = [NSMutableArray arrayWithCapacity:takeCount];
    for (NSUInteger i = 0; i < takeCount; i++) {
        [outEvents addObject:project_event_dict(filtered[i], fields, nil)];
    }

    NSMutableDictionary *res = [@{
        @"anchor": @{
            @"seq": @(anchor.seq), @"timestampMs": @(anchor.timestampMs), @"threadId": @(anchor.threadId),
            @"method": method, @"url": url, @"headers": headers, @"validatorDecodedHex": validatorHex,
        },
        @"total_events": @(totalEvents),
        @"returned_events": @(outEvents.count),
        @"truncated": @(truncated),
        @"summary": sortedSummary,
        @"events": outEvents,
        @"match": matchDict,
    } mutableCopy];
    if (groupMap) {
        res[@"groups"] = [[groupMap allValues] sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
            return [b[@"count"] compare:a[@"count"]];
        }];
    }
    return tool_ok(res);
}

// 把格式化调用栈字符串解析成结构化帧, 让 AI 直接拿 address 续接 disassemble_function/symbolicate,
// 不必自己正则抠地址。同时兼容 DHStackText ("[04] 0x... sub_...+0xac Image + 0x351a32c")
// 和旧 NSThread.callStackSymbols ("0  libSystem.B.dylib  0x... symbol + 44") 两种格式。
static NSArray *parse_callstack_frames(NSString *cs) {
    if (![cs isKindOfClass:NSString.class] || cs.length == 0) return @[];
    static NSRegularExpression *reNative = nil;
    static NSRegularExpression *reLegacy = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        // [04] 0x10645632c sub_106456280+0xac SevenFresh + 0x351a32c
        // or without symbol: [04] 0x10645632c  SevenFresh + 0x351a32c
        reNative = [NSRegularExpression regularExpressionWithPattern:
                    @"^\\[\\s*(\\d+)\\]\\s+(0x[0-9a-fA-F]+)\\s+(?:(.*?)\\+(0x[0-9a-fA-F]+|\\d+)\\s+)?(\\S+)\\s+\\+\\s+(0x[0-9a-fA-F]+|\\d+)"
                    options:0 error:nil];
        reLegacy = [NSRegularExpression regularExpressionWithPattern:
                    @"\\d+\\s+(\\S+)\\s+(0x[0-9a-fA-F]+)\\s+(.+?)\\s+\\+\\s+(\\d+)" options:0 error:nil];
    });
    NSMutableArray *frames = [NSMutableArray array];
    int idx = 0;
    for (NSString *line in [cs componentsSeparatedByString:@"\n"]) {
        NSTextCheckingResult *m = [reNative firstMatchInString:line options:0 range:NSMakeRange(0, line.length)];
        if (m) {
            NSString *addr = [line substringWithRange:[m rangeAtIndex:2]];
            NSRange symR = [m rangeAtIndex:3];
            NSRange offR = [m rangeAtIndex:4];
            NSString *sym = (symR.location != NSNotFound) ? [line substringWithRange:symR] : @"";
            NSString *offStr = (offR.location != NSNotFound) ? [line substringWithRange:offR] : @"0";
            NSString *img = [line substringWithRange:[m rangeAtIndex:5]];
            NSString *rva = [line substringWithRange:[m rangeAtIndex:6]];
            unsigned long long offVal = strtoull(offStr.UTF8String, NULL, 0);
            [frames addObject:@{
                @"index":   @(idx++),
                @"image":   img,
                @"address": addr,
                @"symbol":  sym,
                @"offset":  @(offVal),
                @"rva":     rva,
            }];
            continue;
        }
        m = [reLegacy firstMatchInString:line options:0 range:NSMakeRange(0, line.length)];
        if (!m) continue;
        [frames addObject:@{
            @"index":   @(idx++),
            @"image":   [line substringWithRange:[m rangeAtIndex:1]],
            @"address": [line substringWithRange:[m rangeAtIndex:2]],
            @"symbol":  [line substringWithRange:[m rangeAtIndex:3]],
            @"offset":  @([[line substringWithRange:[m rangeAtIndex:4]] integerValue]),
        }];
    }
    return frames;
}

static NSDictionary *event_detail_with_frames(DHLogEntry *e, NSUInteger maxBlobBytes,
                                               BOOL includeDumps) {
    NSDictionary *detail = dh_log_entry_detail_bounded(e, maxBlobBytes, includeDumps);
    NSString *cs = detail[@"callStack"];
    if (!cs.length) return detail;
    NSMutableDictionary *out = [detail mutableCopy];
    out[@"callStackFrames"] = parse_callstack_frames(cs);
    return out;
}

// get_event —— 单条完整详情 (key / iv / 明文 / 密文 / 调用栈 + 结构化帧)
static NSDictionary *tool_get_event(NSDictionary *args) {
    NSNumber *seqN = args[@"seq"];
    if (![seqN isKindOfClass:NSNumber.class]) return tool_err(@"missing 'seq'");
    DHLogEntry *e = [[DHLogStore shared] entryWithSeq:(uint64_t)seqN.unsignedLongLongValue];
    if (!e) return tool_err([NSString stringWithFormat:@"no event with seq %@ in live in-memory buffer (it may have rolled out; use read_app_events or idh_export_events to inspect the stored archive)", seqN]);
    return tool_ok(event_detail_with_frames(e, NSUIntegerMax, YES));
}

// get_call —— 依据真实 token 关联入口/出口与同步后代，不通过 detail 或 TID 猜测。
static NSDictionary *tool_get_call(NSDictionary *args) {
    NSString *callID = args[@"call_id"];
    if (![callID isKindOfClass:NSString.class] || callID.length > 100) return tool_err(@"call_id required");
    NSArray *pieces = [callID componentsSeparatedByString:@":"];
    if (pieces.count != 2 || ![[NSUUID alloc] initWithUUIDString:pieces[0]] || ![pieces[1] length] ||
        [pieces[1] rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location != NSNotFound)
        return tool_err(@"call_id must contain a process generation and a decimal token");
    NSString *generation = pieces[0];
    for (NSString *field in @[@"limit", @"max_blob_bytes", @"max_output_bytes"]) {
        id value = args[field];
        if (value && (![value isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID() ||
            !isfinite([value doubleValue]) || floor([value doubleValue]) != [value doubleValue]))
            return tool_err(@"get_call budgets must be integer numbers");
    }
    id includeChildren = args[@"include_children"];
    if (includeChildren && (![includeChildren isKindOfClass:NSNumber.class] ||
        CFGetTypeID((__bridge CFTypeRef)includeChildren) != CFBooleanGetTypeID()))
        return tool_err(@"include_children must be boolean");
    NSInteger limit = args[@"limit"] ? [args[@"limit"] integerValue] : 50;
    NSInteger blob = args[@"max_blob_bytes"] ? [args[@"max_blob_bytes"] integerValue] : 256;
    NSInteger byteLimit = args[@"max_output_bytes"] ? [args[@"max_output_bytes"] integerValue] : 512 * 1024;
    if (limit < 1 || limit > 200 || blob < 0 || blob > 8192 || byteLimit < 4096 || byteLimit > 2 * 1024 * 1024)
        return tool_err(@"get_call budget out of range");
    BOOL children = args[@"include_children"] ? [args[@"include_children"] boolValue] : YES;
    NSArray<DHLogEntry *> *snapshot = [[DHLogStore shared] snapshot];
    NSMutableSet *ids = [NSMutableSet setWithObject:callID];
    if (children) {
        for (unsigned depth = 0; depth < DH_CALL_DEPTH_MAX; depth++) {
            NSUInteger before = ids.count;
            for (DHLogEntry *e in snapshot) {
                NSDictionary *c = e.eventContext;
                if (![c[@"processGeneration"] isEqual:generation]) continue;
                if ([ids containsObject:c[@"parentCallId"] ?: @""] && [c[@"callId"] length]) [ids addObject:c[@"callId"]];
            }
            if (ids.count == before) break;
        }
    }
    DHLogEntry *entry = nil, *leave = nil, *aborted = nil;
    NSMutableArray *events = [NSMutableArray array]; NSUInteger matched = 0, bytes = 0;
    BOOL truncated = NO;
    for (DHLogEntry *e in snapshot) {
        NSDictionary *c = e.eventContext;
        if (![c[@"processGeneration"] isEqual:generation]) continue;
        BOOL root = [c[@"callId"] isEqual:callID];
        if (root && [c[@"phase"] isEqual:@"entry"]) entry = e;
        if (root && [c[@"phase"] isEqual:@"leave"]) leave = e;
        if (root && [c[@"phase"] isEqual:@"aborted"]) aborted = e;
        if (![ids containsObject:c[@"callId"] ?: @""] && !(children && [ids containsObject:c[@"parentCallId"] ?: @""])) continue;
        matched++;
        if (events.count >= (NSUInteger)limit || truncated) { truncated = YES; continue; }
        NSDictionary *detail = event_detail_with_frames(e, (NSUInteger)blob, NO);
        NSData *json = [NSJSONSerialization dataWithJSONObject:detail options:0 error:nil];
        if (json.length > (NSUInteger)byteLimit - bytes) { truncated = YES; continue; }
        bytes += json.length; [events addObject:detail];
    }
    if (!matched) return tool_err(@"call events are unknown or no longer retained in the bounded store");
    NSString *status = aborted ? @"aborted" : entry && leave ? @"paired"
        : entry && [entry.eventContext[@"pairing"] isEqual:@"entry-only"] ? @"entry-only"
        : entry ? @"open-or-leave-not-retained" : leave ? @"entry-not-retained" : @"root-not-retained";
    return tool_ok(@{@"callId": callID, @"processGeneration": generation, @"status": status,
        @"retainedPair": @(entry && leave), @"resultTruncated": @(truncated), @"matched": @(matched),
        @"abortedSeq":aborted?[NSString stringWithFormat:@"%llu",aborted.seq]:(id)NSNull.null,
        @"entrySeq": entry ? [NSString stringWithFormat:@"%llu", entry.seq] : (id)[NSNull null],
        @"leaveSeq": leave ? [NSString stringWithFormat:@"%llu", leave.seq] : (id)[NSNull null],
        @"parentScope": @"active-paired-synchronous-functions", @"events": events,
        @"contextLostTotal": [NSString stringWithFormat:@"%llu", dh_call_context_lost()]});
}

// export_events —— 按 seq 升序分页导出完整 JSON；固定上界避免新事件插入扰动翻页。
static NSDictionary *tool_export_events(NSDictionary *args) {
    NSNumber *afterN = [args[@"after_seq"] isKindOfClass:NSNumber.class] ? args[@"after_seq"] : nil;
    NSNumber *untilN = [args[@"until_seq"] isKindOfClass:NSNumber.class] ? args[@"until_seq"] : nil;
    if ((afterN && afterN.longLongValue < 0) || (untilN && untilN.longLongValue < 0))
        return tool_err(@"after_seq and until_seq must be >= 0");

    NSInteger limit = [args[@"limit"] isKindOfClass:NSNumber.class] ? [args[@"limit"] integerValue] : 25;
    if (limit <= 0 || limit > 100) return tool_err(@"limit must be between 1 and 100");
    NSInteger maxBlob = [args[@"max_blob_bytes"] isKindOfClass:NSNumber.class]
        ? [args[@"max_blob_bytes"] integerValue] : 64 * 1024;
    if (maxBlob < 0 || maxBlob > 1024 * 1024)
        return tool_err(@"max_blob_bytes must be between 0 and 1048576");
    BOOL includeDumps = [args[@"include_dumps"] isKindOfClass:NSNumber.class] &&
                        [args[@"include_dumps"] boolValue];

    uint64_t afterSeq = afterN ? afterN.unsignedLongLongValue : 0;
    DHLogStore *store = [DHLogStore shared];
    uint64_t currentMax = (uint64_t)[store totalCount];
    uint64_t snapshotUntil = untilN ? MIN(untilN.unsignedLongLongValue, currentMax) : currentMax;
    if (afterSeq > snapshotUntil)
        return tool_err(@"after_seq must not exceed the effective snapshot_until_seq");

    NSInteger cat = category_from_string(args[@"category"]);
    NSString *query = [args[@"query"] isKindOfClass:NSString.class] ? args[@"query"] : @"";
    NSUInteger minSize = [args[@"min_size"] isKindOfClass:NSNumber.class] ? [args[@"min_size"] unsignedIntegerValue] : 0;
    NSUInteger maxSize = [args[@"max_size"] isKindOfClass:NSNumber.class] ? [args[@"max_size"] unsignedIntegerValue] : 0;
    NSString *outHexEq = [args[@"output_hex"] isKindOfClass:NSString.class] ? args[@"output_hex"] : nil;
    NSString *outHexPre = [args[@"output_hex_prefix"] isKindOfClass:NSString.class] ? args[@"output_hex_prefix"] : nil;
    NSNumber *outLen = [args[@"output_len"] isKindOfClass:NSNumber.class] ? args[@"output_len"] : nil;
    NSNumber *tid = [args[@"thread_id"] isKindOfClass:NSNumber.class] ? args[@"thread_id"] : nil;
    uint64_t sinceMs = [args[@"since_ts_ms"] isKindOfClass:NSNumber.class] ? [args[@"since_ts_ms"] unsignedLongLongValue] : 0;
    uint64_t untilMs = [args[@"until_ts_ms"] isKindOfClass:NSNumber.class] ? [args[@"until_ts_ms"] unsignedLongLongValue] : 0;
    NSString *stackHas = [args[@"stack_contains"] isKindOfClass:NSString.class] ? args[@"stack_contains"] : nil;

    NSArray *source = [store snapshotMatching:query category:cat minInputSize:minSize maxInputSize:maxSize];
    NSMutableArray *events = [NSMutableArray arrayWithCapacity:(NSUInteger)limit];
    NSUInteger matched = 0;
    uint64_t lastSeq = afterSeq;
    for (DHLogEntry *e in source) {
        if (e.seq <= afterSeq || e.seq > snapshotUntil) continue;
        if (!event_passes_extra(e, outHexEq, outHexPre, outLen, tid, sinceMs, untilMs, stackHas)) continue;
        matched++;
        if ((NSInteger)events.count >= limit) continue;
        [events addObject:event_detail_with_frames(e, (NSUInteger)maxBlob, includeDumps)];
        lastSeq = e.seq;
    }
    BOOL hasMore = matched > events.count;
    id nextAfter = hasMore ? (id)@(lastSeq) : (id)[NSNull null];
    return tool_ok(@{
        @"format": @"iosdecrypthub.events.v1",
        @"server_version": @DH_VERSION_STR,
        @"process": [store processInfo] ?: @{},
        @"order": @"seq_ascending",
        @"count": @(events.count),
        @"matched_after_cursor": @(matched),
        @"max_blob_bytes": @(maxBlob),
        @"include_dumps": includeDumps ? @YES : @NO,
        @"cursor": @{
            @"after_seq": @(afterSeq),
            @"snapshot_until_seq": @(snapshotUntil),
            @"next_after_seq": nextAfter,
            @"has_more": hasMore ? @YES : @NO,
        },
        @"events": events,
        @"retention_note": @"The cursor fixes the upper sequence bound, but events can still disappear if the configured in-memory retention limit evicts them during export.",
        @"sensitive_data_warning": @"Export may contain keys, plaintext, ciphertext, tokens, paths, and request data. Store and share it as sensitive material.",
    });
}

// query_noise —— 噪声板块事件 (被过滤掉的高频调用)
static NSDictionary *tool_query_noise(NSDictionary *args) {
    NSString *b = args[@"board"];
    DHNoiseBoard board = [b isEqualToString:@"sys"] ? DHNoiseBoardSys : DHNoiseBoardCrypto;
    NSString *q = [args[@"query"] isKindOfClass:NSString.class] ? args[@"query"] : @"";
    NSInteger limit = [args[@"limit"] isKindOfClass:NSNumber.class] ? [args[@"limit"] integerValue] : 100;
    if (limit <= 0 || limit > 1000) limit = 100;
    NSArray *src = [[DHLogStore shared] snapshotNoiseMatching:q board:board];
    NSMutableArray *out = [NSMutableArray array];
    for (NSInteger i = (NSInteger)src.count - 1; i >= 0 && (NSInteger)out.count < limit; i--)
        [out addObject:dh_log_entry_summary(src[i])];
    return tool_ok(@{@"board": (board == DHNoiseBoardSys) ? @"sys" : @"crypto",
                     @"count": @(out.count), @"events": out});
}

// list_files —— 沙箱目录列举 (Documents/Library/tmp)
// set_pause —— 暂停/恢复记录 (全局或按分类)
static NSDictionary *tool_set_pause(NSDictionary *args) {
    if(args[@"category"] && ![args[@"category"] isKindOfClass:NSString.class]) return tool_err(@"category must be a string");
    NSNumber *paused = args[@"paused"];
    if (![paused isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)paused)!=CFBooleanGetTypeID()) return tool_err(@"need 'paused' (bool)");
    DHLogStore *s = [DHLogStore shared];
    NSString *cat = args[@"category"];
    if ([cat isKindOfClass:NSString.class] && ![cat isEqualToString:@"all"]) {
        NSInteger c = category_from_string(cat);
        if (c < 0) return tool_err([NSString stringWithFormat:@"invalid category: %@", cat]);
        [s setPaused:paused.boolValue forCategory:(DHCategory)c];
        return tool_ok(@{@"category": cat, @"paused": @(paused.boolValue)});
    }
    s.paused = paused.boolValue;
    return tool_ok(@{@"category": @"all", @"paused": @(paused.boolValue)});
}

// clear_events —— 清空内存事件 (破坏性; 落盘文件不动, 仍可 /download 取回)
static NSDictionary *tool_clear_events(NSDictionary *args) {
    if(args[@"category"] && ![args[@"category"] isKindOfClass:NSString.class]) return tool_err(@"category must be a string");
    NSString *cat = args[@"category"];
    DHLogStore *s = [DHLogStore shared];
    if ([cat isKindOfClass:NSString.class] && ![cat isEqualToString:@"all"]) {
        NSInteger c = category_from_string(cat);
        if (c < 0) return tool_err([NSString stringWithFormat:@"invalid category: %@", cat]);
        [s clearMemoryEventsForCategory:c];
        return tool_ok(@{@"cleared": cat});
    }
    [s clearMemoryEvents];
    return tool_ok(@{@"cleared": @"all"});
}

static DHNoiseBoard noise_board_from(NSDictionary *args) {
    return [args[@"board"] isEqualToString:@"sys"] ? DHNoiseBoardSys : DHNoiseBoardCrypto;
}



// get_noise_config —— 某板块噪声过滤开关 + 特征串清单


// set_noise_config —— 开关 / 增删噪声特征串


// clear_noise —— 清空某板块噪声事件 (内存, 不动落盘)
static NSDictionary *tool_clear_noise(NSDictionary *args) {
    DHNoiseBoard b = noise_board_from(args);
    [[DHLogStore shared] clearNoiseForBoard:b];
    return tool_ok(@{@"cleared": (b == DHNoiseBoardSys) ? @"sys" : @"crypto"});
}

NSDictionary *DHCapabilityEventsExecute(NSString *name, NSDictionary *args) {
    if ([name isEqualToString:@"query_events"]) return tool_query_events(args);
    if ([name isEqualToString:@"wait_events"]) return tool_wait_events(args);
    if ([name isEqualToString:@"correlate_request"]) return tool_correlate_request(args);
    if ([name isEqualToString:@"get_event"]) return tool_get_event(args);
    if ([name isEqualToString:@"export_events"]) return tool_export_events(args);
    if ([name isEqualToString:@"query_noise"]) return tool_query_noise(args);
    if ([name isEqualToString:@"set_pause"]) return tool_set_pause(args);
    if ([name isEqualToString:@"clear_events"]) return tool_clear_events(args);
    if ([name isEqualToString:@"clear_noise"]) return tool_clear_noise(args);
    if ([name isEqualToString:@"get_call"]) return tool_get_call(args);
    return nil;
}
