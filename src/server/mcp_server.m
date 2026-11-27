#if !DH_DEVICE_SESSIONS
// mcp_server.m — MCP 服务器实现
//
// MCP over JSON-RPC 2.0。方法分发 + 工具执行 + 标准 content 信封。
// 传输层 (HTTP/SSE/会话头) 在 http_server.m 的 handle_mcp 里。

#import <Foundation/Foundation.h>
#import "../session/idh_mcp_result.h"
#import "../core/dh_capability_dispatch.h"
#import "mcp_server.h"
#define MCP_SERVER_NAME     "ios-decrypt-helper"
#ifndef DH_VERSION_STR
#define DH_VERSION_STR "0.0.0"   // 兜底; 正常由 Makefile -D 注入(单一真相源)
#endif
#define MCP_SERVER_VERSION  DH_VERSION_STR
#define MCP_DEFAULT_PROTO   "2024-11-05"

// 我方支持的协议版本 (initialize 时若客户端请求其一则原样回应, 否则回默认)
static NSArray<NSString *> *mcp_supported_protocols(void) {
    return @[@"2024-11-05", @"2025-03-26", @"2025-06-18"];
}

// ============================================================
// JSON-RPC 应答构造
// ============================================================
static NSDictionary *rpc_result(id reqId, NSDictionary *result) {
    return @{@"jsonrpc": @"2.0", @"id": reqId ?: [NSNull null], @"result": result ?: @{}};
}

static NSDictionary *rpc_error(id reqId, NSInteger code, NSString *message) {
    return @{@"jsonrpc": @"2.0", @"id": reqId ?: [NSNull null],
             @"error": @{@"code": @(code), @"message": message ?: @"error"}};
}

// MCP 协议分发
// ============================================================
static NSArray *mcp_tools(void) {
    NSMutableArray *tools=[NSMutableArray new];
    for(NSDictionary *operation in [DHCapabilityDispatcher operations])
        [tools addObject:@{@"name":operation[@"name"],@"description":operation[@"description"],
            @"inputSchema":operation[@"inputSchema"],@"annotations":@{@"readOnlyHint":operation[@"readOnly"]}}];
    return tools;
}

@implementation MCPServer

+ (NSString *)sessionId {
    static NSString *sid = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ sid = [[NSUUID UUID] UUIDString]; });
    return sid;
}

+ (nullable NSDictionary *)handleMessage:(NSDictionary *)message {
    if (![message isKindOfClass:NSDictionary.class])
        return rpc_error(nil, -32600, @"Invalid Request");

    NSString *method = message[@"method"];
    id reqId = message[@"id"];                 // 缺失 => 通知
    BOOL isNotification = (reqId == nil);

    if (![method isKindOfClass:NSString.class]) {
        return isNotification ? nil : rpc_error(reqId, -32600, @"Invalid Request: missing method");
    }

    // ---- 通知 (无需应答) ----
    if (isNotification) {
        // notifications/initialized 等: 收下即可, 不回应答体。
        return nil;
    }

    NSDictionary *params = [message[@"params"] isKindOfClass:NSDictionary.class] ? message[@"params"] : @{};

    // ---- initialize ----
    if ([method isEqualToString:@"initialize"]) {
        NSString *reqProto = params[@"protocolVersion"];
        NSString *proto = ([reqProto isKindOfClass:NSString.class] &&
                           [mcp_supported_protocols() containsObject:reqProto])
                          ? reqProto : @MCP_DEFAULT_PROTO;
        return rpc_result(reqId, @{
            @"protocolVersion": proto,
            @"capabilities": @{@"tools": @{@"listChanged": @NO}},
            @"serverInfo": @{@"name": @MCP_SERVER_NAME, @"version": @MCP_SERVER_VERSION},
            @"instructions": @"iOS binary analysis tools: disassemble, analyze_function, list_imports, get_macho_info.",
        });
    }

    // ---- ping ----
    if ([method isEqualToString:@"ping"]) {
        return rpc_result(reqId, @{});
    }

    // ---- tools/list ----
    if ([method isEqualToString:@"tools/list"]) {
        return rpc_result(reqId, @{@"tools": mcp_tools()});
    }

    // ---- tools/call ----
    if ([method isEqualToString:@"tools/call"]) {
        NSString *name = params[@"name"];
        NSDictionary *args = [params[@"arguments"] isKindOfClass:NSDictionary.class] ? params[@"arguments"] : @{};
        if (![name isKindOfClass:NSString.class])
            return rpc_error(reqId, -32602, @"Invalid params: missing tool name");

        NSDictionary *domain = [DHCapabilityDispatcher execute:name arguments:args];
        BOOL failed = ![domain[@"ok"] boolValue];
        NSDictionary *data = failed ? @{@"ok":@NO,@"error":domain[@"error"][@"code"],@"details":domain[@"error"]} : domain[@"data"];
        return rpc_result(reqId, IDHMCPToolResult(data, failed));
    }

    return rpc_error(reqId, -32601, [NSString stringWithFormat:@"Method not found: %@", method]);
}

@end

#endif
