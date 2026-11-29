// state domain: owns runtime behavior, independent of transport and clients.
#import "dh_capability_domains.h"
#import "dh_capability_common.h"
#import "log_store.h"
#import "dh_log_json.h"
#import "dh_capture.h"
#import "dh_capture_schema.h"
#import "dh_capability.h"
#import "dh_thunk.h"
#import "dh_event.h"
#import "dh_health.h"
#import "dh_noise.h"
#import "dh_unwind.h"
#import "dh_flow.h"
#import "hook_webkit.h"
#import "dh_symtab.h"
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
#ifndef DH_VERSION_STR
#define DH_VERSION_STR "0.0.0"
#endif

static NSDictionary *tool_get_stats(NSDictionary *args) {
    dh_transport_snapshot transport = dh_health_transport_get();
    DHLogStore *s = [DHLogStore shared];
    NSMutableDictionary *byCat = [NSMutableDictionary dictionary];
    for (NSInteger c = 0; c < dh_log_category_count(); c++)   // 由分类表派生, 不再硬编码
        byCat[@(dh_log_category_name(c))] = @([s countForCategory:(DHCategory)c]);
    NSMutableDictionary *capture = [NSMutableDictionary dictionary];
    for (int i = 0; i < DH_CAP_SUB_COUNT; i++)
        capture[@(dh_capture_sub_name((dh_cap_sub)i))] = @(dh_capture_sub_enabled((dh_cap_sub)i));
    const char *hsum = dh_health_summary();
    return tool_ok(@{
        @"total":      @([s totalCount]),
        @"paused":     @(s.paused),
        @"byCategory": byCat,
        @"capture":    capture,
        @"logBytes":   @([s totalLogBytes]),
        @"port":       @(transport.port),
        @"listen":     [NSString stringWithUTF8String:transport.listen],   // loopback | any
        @"pipeline":   [s pipelineStats],
        @"process":    [s processInfo] ?: @{},
        @"noise":      @{@"crypto": @([s noiseCountForBoard:DHNoiseBoardCrypto]),
                         @"sys":    @([s noiseCountForBoard:DHNoiseBoardSys])},
        @"health":     @{
            @"hookFails":     @(dh_health_hook_fail_count()),
            @"persistFailed": dh_health_persist_failed() ? @YES : @NO,
            @"httpFailed":    dh_health_http_failed() ? @YES : @NO,
            @"summary":       (hsum && hsum[0]) ? @(hsum) : @"",
        },
    });
}

// get_capabilities —— 能力握手。上层 AI 首个应调用的工具: 拿到插件版本 / 打包变体 / CPU 架构 /
// 当前阶段(观测 or 改写) / 各档 hook 能力位, 据此决定后续用哪一档 hook, 不对着做不到的能力空转。
static NSDictionary *tool_get_capabilities(NSDictionary *args) {
    (void)args;
    uint32_t bits = dh_capability_bits();
    dh_variant v = dh_variant_current();
    BOOL inlineAvailable = dh_thunk_inline_available() != 0;
    BOOL traceAvailable = DHQBDIAvailable();
    NSMutableArray *dynamicHooks = [NSMutableArray arrayWithArray:@[@"hook_import", @"hook_method"]];
    if (inlineAvailable) [dynamicHooks addObject:@"hook_inline"];
    return tool_ok(@{
        @"pluginVersion":  @DH_VERSION_STR,
        @"processGeneration": DHProcessGeneration(), @"eventSchemaVersion": @2,
        @"flowProtection":@{@"backend":@"owned-bridge stack reconciliation",@"boundaryDetection":@YES,@"transparentVMExceptions":@NO,@"maxGuardsPerThread":@64,@"state":DHFlowState()},
        @"hookABI": @{@"fixedGPRStackForwarding": @YES, @"maxStackBytes": @256, @"maxArguments": @32,
            @"CPostRequiresDeclaration": @YES, @"floatAggregatePost": @NO, @"exceptionUnwind": @NO},
        @"stackUnwind":@{@"backend":dh_unwind_available()?@"system-libunwind":@"unavailable",@"maxFrames":@(DH_STACK_MAX),@"thunkCFI":@YES,@"symbolication":@"deferred",@"scope":@"synchronous-native-thread; metadata gaps and budgets reported"},
        @"liveTrace":@{@"maxSessions":@8,@"maxInstructions":@8192,@"maxPage":@256,@"originalThreadAndStack":@YES,@"budgetAction":@"stop recording; continue original",@"normalReturnRequired":@YES},
        @"nativeControlTrace":@{@"linked":@(DHLiveAvailable() && inlineAvailable),@"explicitPreparationRequired":@YES,@"defaultEnabled":@NO,@"sharedSessionBudget":@8,@"nativeABI":@"darwin-fixed-gpr",@"arbitrarySwiftABI":@NO,@"state":DHControlBackendState()},
        @"variant":        @(dh_variant_id(v)),
        @"variantLabel":   @(dh_variant_label(v)),
        @"arch":           @(dh_cpu_arch()),
        @"phase":          @"observe",   // 一期: 只观测; 二期: override(改写参数/返回值)
        @"capabilities":   @{
            @"hook_import":   (bits & DH_CAPBIT_HOOK_IMPORT)   ? @YES : @NO,  // fishhook GOT 改写
            @"hook_method":   (bits & DH_CAPBIT_HOOK_METHOD)   ? @YES : @NO,  // ObjC swizzle
            @"unpack":        (bits & DH_CAPBIT_UNPACK)        ? @YES : @NO,   // 脱壳
            @"hook_inline":   @(inlineAvailable),
            @"trace_function": @(traceAvailable),
            @"trace_live": @(DHLiveAvailable() && inlineAvailable), @"native_stack_unwind": @(dh_unwind_available()),@"native_stack_recipes":@((BOOL)dh_unwind_recipe_available()),@"operation_flow":@YES,@"swift_task_flow":@(inlineAvailable),
            @"trace_native_control":@(DHLiveAvailable() && inlineAvailable),
        },
        @"capabilityBits": @(bits),
        @"process":        [[DHLogStore shared] processInfo] ?: @{},
        @"dynamicHookTools": dynamicHooks,
        @"backends": @{
            @"inline": inlineAvailable ? @"dobby" : @"unavailable",
            @"trace": traceAvailable ? @"qbdi" : @"unavailable",
        },
        // 标准 crypto hook 全空时的通用排查路径。让 Agent 在第一次握手就拿到这条引导,
        // 而不是只对着 CCCrypt/EVP 空转。
        @"guidance": @{
            @"whenNoCryptoEvents": @[
                @"标准 sym/asym/digest hook 全空、但网络层已有密文时，先 get_capture_coverage 确认 blind spot。",
                @"用 list_images → list_imports 找静态加密库仍会调用的「指针+长度」导入(mlock/memcpy/read/send/getrandom)。",
                @"用 hook_import + capture_memory 在命中瞬间抓缓冲区；只存指针、事后 read_memory 通常已被释放/复用。",
                @"候选 key 必须做「解密 + 回加密逐字节一致」闭环，并多次触发确认 key 生命周期。",
            ],
        },
    });
}

// get_diag —— 审查/诊断日志时间线 (board 省略=全部板块) + 未挂上的符号清单
static NSDictionary *tool_get_diag(NSDictionary *args) {
    NSString *b = args[@"board"];
    int board = -1;
    if      ([b isEqualToString:@"general"]) board = DH_DIAG_GENERAL;
    else if ([b isEqualToString:@"crypto"])  board = DH_DIAG_CRYPTO;
    else if ([b isEqualToString:@"file"])    board = DH_DIAG_FILE;
    else if ([b isEqualToString:@"sys"])     board = DH_DIAG_SYS;
    else if ([b isEqualToString:@"dump"])    board = DH_DIAG_DUMP;
    const char *txt = dh_diag_dump(board);
    const char *unh = dh_health_hook_unhooked();
    return tool_ok(@{
        @"board":    [b isKindOfClass:NSString.class] ? b : @"all",
        @"diag":     (txt && txt[0]) ? @(txt) : @"",
        @"unhooked": (unh && unh[0]) ? @(unh) : @"",
        @"pipeline": [[DHLogStore shared] pipelineStats],
    });
}

// ============================================================
// get_capture_coverage —— 「为什么抓不到」自检
//
// 逐层检查本进程的导入表: 符号出现在任何镜像的导入表里 → fishhook 可拦截(该层可用);
// 全都没有 → 该层要么没被这个 App 用, 要么已被静态链接进二进制(不可 hook)。
// 这正是分析 B站/中国移动时反复要手工试的事情, 固化成一条工具调用。
// ObjC 层(NSURLSession/NSURLConnection)不看导入表, 运行时 swizzle 恒可用。
// ============================================================
static NSDictionary *tool_get_capture_coverage(NSDictionary *args) {
    (void)args;
    NSArray *items = @[
        @[@"NSURLSession (ObjC)", @"", @"运行时 swizzle, 恒可用"],
        @[@"NSURLConnection (ObjC)", @"", @"运行时 swizzle, 恒可用"],
        @[@"OpenSSL/BoringSSL TLS", @"SSL_write", @"App 自带 TLS 才走这里"],
        @[@"OpenSSL/BoringSSL TLS", @"SSL_write_ex", @""],
        @[@"Apple SecureTransport", @"SSLWrite", @"Apple 命名无下划线: SSLWrite/SSLRead"],
        @[@"Apple SecureTransport", @"SSLRead", @""],
        @[@"BSD socket", @"socket", @"fd 生命周期跟踪"],
        @[@"BSD socket", @"accept", @"服务端连接登记"],
        @[@"BSD socket", @"connect", @"自研网络栈入口(可拿 ip:port)"],
        @[@"BSD socket", @"send", @"TLS 密文; 仅能解 ClientHello SNI"],
        @[@"BSD socket", @"sendto", @""],
        @[@"BSD socket", @"sendmsg", @""],
        @[@"BSD socket", @"recv", @""],
        @[@"BSD socket", @"recvfrom", @""],
        @[@"BSD socket", @"recvmsg", @""],
        @[@"BSD socket", @"read", @"仅对已跟踪 socket fd 记录"],
        @[@"BSD socket", @"write", @"仅对已跟踪 socket fd 记录"],
        @[@"BSD socket", @"getaddrinfo", @"域名解析"],
        @[@"Network.framework", @"nw_connection_send", @"NW 栈的明文入口"],
        @[@"Network.framework", @"nw_connection_receive", @"NW 栈的明文接收"],
        @[@"WebSocket (ObjC)", @"", @"NSURLSessionWebSocketTask 真实子类 send/recv/ping"],
        @[@"WebKit (ObjC)", @"", @"宿主侧 WKWebView 导航/JS bridge/Cookie/Scheme；不含 WebContent/Networking 进程"],
        @[@"Security RSA (modern)", @"SecKeyCreateEncryptedData", @""],
        @[@"Security RSA (legacy)", @"SecKeyEncrypt", @""],
        @[@"OpenSSL RSA", @"RSA_public_encrypt", @"静态链接时不可 hook"],
        @[@"OpenSSL RSA", @"EVP_PKEY_encrypt", @""],
        @[@"CommonCrypto", @"CCCrypt", @"对称加密(AES/DES)"],
        @[@"CommonCrypto RNG", @"CCRandomGenerateBytes", @"随机数(RSA 填充常用)"],
        @[@"Security RNG", @"SecRandomCopyBytes", @""],
    ];
    int imageCount = dh_symtab_image_count();
    NSMutableArray *rows = [NSMutableArray array];
    NSMutableDictionary *layerAvail = [NSMutableDictionary dictionary];
    for (NSArray *item in items) {
        NSString *layer = item[0], *sym = item[1], *hint = item[2];
        BOOL available = YES;
        int images = 0;
        if (sym.length) {
            for (int i = 0; i < imageCount; i++) {
                if (dh_symtab_imports(i, sym.UTF8String, 0, NULL, NULL) > 0) {
                    images++;
                    if (images >= 3) break;   // 只需判断可用性, 找到几处即可提前收工(全量扫描会很慢)
                }
            }
            available = images > 0;
        }
        NSNumber *prev = layerAvail[layer];
        layerAvail[layer] = (prev && ![prev boolValue]) ? @(available) : @(prev ? YES : available);
        [rows addObject:@{@"layer": layer,
                          @"symbol": sym.length ? sym : @"(runtime swizzle)",
                          @"available": available ? @YES : @NO,
                          @"images_importing": @(images),
                          @"hint": hint}];
    }
    NSMutableArray *blind = [NSMutableArray array];
    for (NSString *layer in layerAvail) if (![layerAvail[layer] boolValue]) [blind addObject:layer];
    return tool_ok(@{
        @"images_scanned": @(imageCount),
        @"layers": rows,
        @"blind_spots": blind,
        @"note": @"available=YES: 符号出现在某镜像导入表, fishhook 可拦截; 它只表示候选可用, 不代表当前请求一定经过该层。NO: 未被本 App 使用或已静态链接(不可 hook) —— 后者只能改走其调用层的 ObjC/Swift 入口取证。",
    });
}

static NSDictionary *tool_get_webkit_probe(NSDictionary *args) {
    (void)args;
    return tool_ok(dh_webkit_probe_snapshot());
}

static NSDictionary *tool_set_webkit_probe(NSDictionary *args) {
    if(![args isKindOfClass:NSDictionary.class] || args.count!=5 || ![args[@"process_generation"] isEqual:DHProcessGeneration()])return tool_err(@"missing or stale process_generation or invalid probe fields");
    NSMutableDictionary *changes=[args mutableCopy];[changes removeObjectForKey:@"process_generation"];
    if(!dh_webkit_probe_set_config(changes))return tool_err(@"invalid probe config: enabled/redact booleans and allow/deny unique hostname arrays (max16 entries,253 characters each) required");
    return tool_ok(dh_webkit_probe_snapshot());
}


// agent_ping —— 最轻量探活。
//
// 为什么需要: 引擎/目标一崩，客户端看到的是 RemoteDisconnected 或超时，
// 分不清「目标崩了」还是「这条命令很慢」。这个工具只回答「你还活着吗」，
// 是排查第一步该调的。
//
// 注意这里**没有**服务端超时: tool_get_stats 是同步调用, 无法被安全放弃。
// 客户端侧的超时(idh-cli 默认 15s)才是真正的兜底。别在这个工具的文档里
// 承诺它自己会限时 —— 那是虚假保证。
static NSDictionary *tool_agent_ping(NSDictionary *args) {
    NSDate *t0 = [NSDate date];
    // tool_get_stats 返回的是领域结果，真实数据在 data 下。
    NSDictionary *st = tool_get_stats(@{});
    NSDictionary *proc = st[@"data"][@"process"];
    NSTimeInterval ms = -[t0 timeIntervalSinceNow] * 1000.0;
    return tool_ok(@{
        @"alive": @YES,
        // 进程内耗时, 不含网络往返。和客户端 15s 超时对比时不要当成 RTT。
        @"elapsed_ms": @((NSInteger)ms),
        @"pid": proc[@"pid"] ?: @0,
        @"app": proc[@"appName"] ?: @"",
    });
}


NSDictionary *DHCapabilityStateExecute(NSString *name, NSDictionary *args) {
    if ([name isEqualToString:@"get_capabilities"]) return tool_get_capabilities(args);
    if ([name isEqualToString:@"get_stats"]) return tool_get_stats(args);
    if ([name isEqualToString:@"get_diag"]) return tool_get_diag(args);
    if ([name isEqualToString:@"get_capture_coverage"]) return tool_get_capture_coverage(args);
    if ([name isEqualToString:@"get_webkit_probe"]) return tool_get_webkit_probe(args);
    if ([name isEqualToString:@"set_webkit_probe"]) return tool_set_webkit_probe(args);
    if ([name isEqualToString:@"agent_ping"]) return tool_agent_ping(args);
    return nil;
}
