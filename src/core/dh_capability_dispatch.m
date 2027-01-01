// Capability execution router and policy. Runtime behavior lives in domains.
#import "dh_capability_dispatch.h"
#import "dh_capability_validation.h"
#import "capabilities/dh_capability_common.h"
#import "capabilities/dh_capability_domains.h"
#import "dh_capture.h"
#import "dh_event.h"
#import "dh_health.h"
#include <string.h>

typedef NSDictionary *(*DHCapabilityDomainExecutor)(NSString *, NSDictionary *);
typedef struct { const char *name; DHCapabilityDomainExecutor execute; } DHCapabilityRoute;
static const DHCapabilityRoute capability_routes[] = {
    {"agent_ping", DHCapabilityStateExecute},
    {"analyze_function", DHCapabilityAnalysisExecute},
    {"clear_events", DHCapabilityEventsExecute},
    {"clear_noise", DHCapabilityEventsExecute},
    {"configure_async_capture", DHCapabilityFlowExecute},
    {"configure_dispatch_entry", DHCapabilityFlowExecute},
    {"configure_swift_capture", DHCapabilityFlowExecute},
    {"correlate_request", DHCapabilityEventsExecute},
    {"disassemble", DHCapabilityAnalysisExecute},
    {"disassemble_function", DHCapabilityAnalysisExecute},
    {"dump_status", DHCapabilityResourcesExecute},
    {"export_events", DHCapabilityEventsExecute},
    {"find_function_refs", DHCapabilityAnalysisExecute},
    {"find_instances", DHCapabilityObjcExecute},
    {"find_objc_methods", DHCapabilityObjcExecute},
    {"find_selector_refs", DHCapabilityAnalysisExecute},
    {"find_string_refs", DHCapabilityAnalysisExecute},
    {"find_xrefs", DHCapabilityAnalysisExecute},
    {"get_async_registrations", DHCapabilityFlowExecute},
    {"get_async_tasks", DHCapabilityFlowExecute},
    {"get_call", DHCapabilityEventsExecute},
    {"get_capabilities", DHCapabilityStateExecute},
    {"get_capture_coverage", DHCapabilityStateExecute},
    {"get_control_trace_state", DHCapabilityHooksExecute},
    {"get_diag", DHCapabilityStateExecute},
    {"get_dispatch_entry_state", DHCapabilityFlowExecute},
    {"get_event", DHCapabilityEventsExecute},
    {"get_flow_diagnostics", DHCapabilityFlowExecute},
    {"get_flow_state", DHCapabilityFlowExecute},
    {"get_macho_info", DHCapabilitySymbolsExecute},
    {"get_memory_mapping", DHCapabilityMemoryExecute},
    {"get_operation_state", DHCapabilityFlowExecute},
    {"get_stats", DHCapabilityStateExecute},
    {"get_swift_events", DHCapabilityFlowExecute},
    {"get_swift_state", DHCapabilityFlowExecute},
    {"get_swift_tasks", DHCapabilityFlowExecute},
    {"get_timer_state", DHCapabilityFlowExecute},
    {"get_unwind_state", DHCapabilityFlowExecute},
    {"get_webkit_probe", DHCapabilityStateExecute},
    {"hook_import", DHCapabilityHooksExecute},
    {"hook_inline", DHCapabilityHooksExecute},
    {"hook_method", DHCapabilityHooksExecute},
    {"list_files", DHCapabilityResourcesExecute},
    {"list_functions", DHCapabilityAnalysisExecute},
    {"list_hooks", DHCapabilityHooksExecute},
    {"list_images", DHCapabilitySymbolsExecute},
    {"list_imports", DHCapabilitySymbolsExecute},
    {"list_keychain_items", DHCapabilityResourcesExecute},
    {"list_loaded_images", DHCapabilitySymbolsExecute},
    {"native_call", DHCapabilityHooksExecute},
    {"objc_build_gpb", DHCapabilityObjcExecute},
    {"objc_call", DHCapabilityObjcExecute},
    {"objc_dump_ivars", DHCapabilityObjcExecute},
    {"objc_export_data", DHCapabilityObjcExecute},
    {"objc_resolve_imp", DHCapabilityObjcExecute},
    {"prepare_control_trace", DHCapabilityHooksExecute},
    {"query_events", DHCapabilityEventsExecute},
    {"query_noise", DHCapabilityEventsExecute},
    {"read_file", DHCapabilityResourcesExecute},
    {"read_memory", DHCapabilityMemoryExecute},
    {"read_memory_batch", DHCapabilityMemoryExecute},
    {"register_unwind_recipe", DHCapabilityFlowExecute},
    {"resolve_symbol", DHCapabilitySymbolsExecute},
    {"run_control_selftest", DHCapabilityHooksExecute},
    {"run_dispatch_entry_selftest", DHCapabilityFlowExecute},
    {"run_flow_selftest", DHCapabilityFlowExecute},
    {"run_hook_selftest", DHCapabilityHooksExecute},
    {"run_live_selftest", DHCapabilityHooksExecute},
    {"run_operation_selftest", DHCapabilityFlowExecute},
    {"run_swift_selftest", DHCapabilityFlowExecute},
    {"run_unwind_selftest", DHCapabilityFlowExecute},
    {"search_memory", DHCapabilityMemoryExecute},
    {"set_pause", DHCapabilityEventsExecute},
    {"set_unwind_recipe_enabled", DHCapabilityFlowExecute},
    {"set_webkit_probe", DHCapabilityStateExecute},
    {"start_dump", DHCapabilityResourcesExecute},
    {"symbolicate", DHCapabilitySymbolsExecute},
    {"trace_control_arm", DHCapabilityHooksExecute},
    {"trace_function", DHCapabilityHooksExecute},
    {"trace_live_arm", DHCapabilityHooksExecute},
    {"trace_live_cancel", DHCapabilityHooksExecute},
    {"trace_live_read", DHCapabilityHooksExecute},
    {"unhook", DHCapabilityHooksExecute},
    {"wait_events", DHCapabilityEventsExecute},
};

static NSDictionary *dispatch_tool(NSString *name, NSDictionary *args) {
    if([@[@"register_unwind_recipe",@"set_unwind_recipe_enabled",@"run_unwind_selftest",@"run_operation_selftest",@"run_swift_selftest",@"configure_swift_capture",@"configure_dispatch_entry",@"run_dispatch_entry_selftest"] containsObject:name] && ![args[@"process_generation"] isEqual:DHProcessGeneration()])return tool_err(@"missing or stale process_generation");
    if([@[@"configure_async_capture",@"run_flow_selftest"] containsObject:name] && ![args[@"process_generation"] isEqual:DHProcessGeneration()])return tool_err(@"missing or stale process_generation");
    if ([@[@"hook_method", @"hook_inline", @"hook_import", @"unhook", @"native_call", @"trace_function", @"objc_call", @"objc_build_gpb", @"run_hook_selftest", @"trace_live_arm", @"trace_live_cancel", @"run_live_selftest",@"prepare_control_trace",@"trace_control_arm",@"run_control_selftest"] containsObject:name]) {
        NSString *generation = args[@"process_generation"];
        if (![generation isKindOfClass:NSString.class] || ![generation isEqualToString:DHProcessGeneration()])
            return tool_err(@"missing or stale process_generation; fetch get_capabilities and re-resolve the target before mutation");
    }
    const char *operation = name.UTF8String;
    for (size_t i = 0; i < sizeof(capability_routes) / sizeof(capability_routes[0]); i++)
        if (strcmp(operation, capability_routes[i].name) == 0)
            return capability_routes[i].execute(name, args);
    return nil;
}

// ---- 重活串行化 ----
// search_memory / find_*_refs / analyze_function 这类工具单次会读几十 MB 宿主内存并跑 Capstone,
// 而 HTTP worker 队列是并发的: AI 客户端并发调用时会出现 N 份内存快照 + N 份 CPU 同时压在宿主
// App 上, 在 2~3GB 设备上足以把被注入进程顶到 jetsam/看门狗阈值(表现就是「App 无报告闪退」)。
// 这里把这类工具统一放到一条串行队列上执行, 单次只允许一个。
static BOOL tool_is_heavy(NSString *name) {
    static NSSet *heavy = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        heavy = [NSSet setWithArray:@[@"search_memory", @"find_xrefs", @"find_string_refs",
                                      @"find_selector_refs", @"find_function_refs",
                                      @"analyze_function", @"disassemble_function",
                                      @"find_objc_methods", @"find_instances", @"export_events", @"start_dump",
                                      @"native_call", @"trace_function", @"run_hook_selftest", @"run_live_selftest", @"trace_live_arm", @"trace_live_cancel",@"configure_async_capture",@"run_flow_selftest",@"configure_swift_capture",@"run_swift_selftest",@"configure_dispatch_entry",@"run_dispatch_entry_selftest",@"prepare_control_trace",@"trace_control_arm",@"run_control_selftest"]];
    });
    return [heavy containsObject:name];
}

static BOOL tool_executes_target_code(NSString *name) {
    static NSSet<NSString *> *executing;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        executing = [NSSet setWithArray:@[@"objc_call", @"objc_build_gpb", @"native_call", @"trace_function", @"prepare_control_trace",
            @"run_hook_selftest", @"run_live_selftest", @"run_control_selftest",
            @"run_flow_selftest", @"run_swift_selftest", @"run_operation_selftest",
            @"run_dispatch_entry_selftest", @"run_unwind_selftest"]];
    });
    return [executing containsObject:name];
}

static NSDictionary *dispatch_tool_scoped(NSString *name, NSDictionary *args) {
    // Transport, inspection and settings work must not capture their own I/O.
    // Explicit target execution must not inherit the transport's suppression.
    // Apply this on the actual execution thread: dispatch_sync may run inline.
    int saved = dh_in_hook;
    dh_in_hook = tool_executes_target_code(name) ? 0 : 1;
    @try { return IDHCapabilityExecuteSafely(name, ^{ return dispatch_tool(name, args); }); }
    @finally { dh_in_hook = saved; }
}

static NSDictionary *dispatch_tool_guarded(NSString *name, NSDictionary *args) {
    if (!tool_is_heavy(name)) return dispatch_tool_scoped(name, args);
    static dispatch_queue_t q = NULL;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        q = dispatch_queue_create("com.iosdecrypthub.capabilities.heavy", DISPATCH_QUEUE_SERIAL);
    });
    // 审计: 重活工具的开始/结束都写进 diag。若宿主在扫描期间被杀, 日志里会留下「开始」但没有
    // 「完成」的那一条 —— 崩溃时间线可直接归因, 不必再靠猜。
    dh_diag_append(DH_DIAG_SYS, "INFO",
                   [[NSString stringWithFormat:@"heavy tool %@ 开始", name] UTF8String]);
    NSTimeInterval t0 = [NSDate timeIntervalSinceReferenceDate];
    __block NSDictionary *res = nil;
    dispatch_sync(q, ^{ res = dispatch_tool_scoped(name, args); });
    double ms = ([NSDate timeIntervalSinceReferenceDate] - t0) * 1000.0;
    dh_diag_append(DH_DIAG_SYS, "INFO",
                   [[NSString stringWithFormat:@"heavy tool %@ 完成 用时 %.0fms", name, ms] UTF8String]);
    return res;
}

// Public domain boundary: no UI, CLI or external tool protocol is involved.
@implementation DHCapabilityDispatcher
+ (NSArray<NSDictionary *> *)operations {
    static NSArray *operations; static dispatch_once_t once;
    dispatch_once(&once, ^{
    NSMutableArray *out = [NSMutableArray new];
    NSSet *extraReads = [NSSet setWithArray:@[@"disassemble", @"analyze_function", @"disassemble_function",
        @"resolve_symbol", @"symbolicate", @"objc_resolve_imp", @"objc_dump_ivars", @"search_memory",
        @"agent_ping", @"correlate_request", @"export_events", @"dump_status", @"trace_live_read"]];
    for (NSDictionary *definition in DHCapabilityOperationDefinitions()) {
        NSString *name = definition[@"name"];
        BOOL readOnly = [extraReads containsObject:name];
        for (NSString *prefix in @[@"get_", @"list_", @"read_", @"query_", @"wait_", @"find_"])
            if ([name hasPrefix:prefix]) readOnly = YES;
        [out addObject:@{@"name": name, @"description": definition[@"description"],
            @"inputSchema": IDHCapabilityStrictSchema(definition[@"inputSchema"]), @"readOnly": readOnly ? @YES : @NO,
            @"requiresProcess": @YES, @"origin": @"process"}];
    }
    operations=[out copy];
    });
    return operations;
}
// The small outer guard also covers schema/metadata failures. Actual runtime
// execution has its own guard inside dispatch_tool_scoped on the real worker.
+ (NSDictionary *)execute:(NSString *)name arguments:(NSDictionary *)arguments {
    return IDHCapabilityExecuteSafely(name, ^{
        if (![name isKindOfClass:NSString.class] || !name.length ||
            [name lengthOfBytesUsingEncoding:NSUTF8StringEncoding] > 64 ||
            ![arguments isKindOfClass:NSDictionary.class])
            return IDHCapabilityError(@"invalid_arguments", nil);
        if ([name isEqualToString:@"capabilities.list"]) {
            NSDictionary *error=IDHCapabilityArgumentError(arguments,@{@"type":@"object",@"properties":@{},@"additionalProperties":@NO});
            return error?IDHCapabilityError(@"invalid_arguments",error):IDHCapabilitySuccess(@{@"operations": [self operations]});
        }
        NSDictionary *definition=nil;
        for (NSDictionary *candidate in [self operations])
            if ([candidate[@"name"] isEqualToString:name]) { definition=candidate; break; }
        if (!definition) return IDHCapabilityError(@"unknown_operation",@{@"operation":name});
        NSDictionary *error=IDHCapabilityArgumentError(arguments,definition[@"inputSchema"]);
        if (error) {
            if ([error[@"path"] isEqual:@"$.process_generation"] && [error[@"message"] isEqual:@"unknown argument"]) {
                error = @{@"path": @"$.process_generation",
                          @"message": @"unknown argument; use processGeneration (camelCase) for process identity — process_generation is only an optional event-context filter on query_events"};
            }
            return IDHCapabilityError(@"invalid_arguments",error);
        }
        NSDictionary *result=dispatch_tool_guarded(name,arguments);
        return result?:IDHCapabilityError(@"unknown_operation",@{@"operation":name});
    });
}
@end
