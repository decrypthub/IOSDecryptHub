#pragma once

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>

// One internal result contract shared by Agent and idhjd. Standard MCP content
// and structuredContent are peers, never an MCP result nested in another result.
static inline NSDictionary *IDHMCPToolResult(NSDictionary *payload, BOOL failed) {
    NSDictionary *value = payload ?: @{};
    if (![NSJSONSerialization isValidJSONObject:value]) {
        value = @{ @"ok": @NO, @"error": @"serialization_failed" };
        failed = YES;
    }
    NSData *encoded = [NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];
    NSString *text = [[NSString alloc] initWithData:encoded encoding:NSUTF8StringEncoding];
    return @{ @"content": @[@{ @"type": @"text", @"text": text ?: @"{}" }],
              @"structuredContent": value, @"isError": failed ? @YES : @NO };
}

static inline NSDictionary *IDHMCPToolError(NSString *code, NSDictionary *details) {
    NSMutableDictionary *value = [@{ @"ok": @NO, @"error": code.length ? code : @"protocol_error" } mutableCopy];
    if (details.count) value[@"details"] = details;
    return IDHMCPToolResult(value, YES);
}

static inline BOOL IDHMCPToolResultIsValid(id value) {
    if (![value isKindOfClass:NSDictionary.class]) return NO;
    NSDictionary *result = value;
    id flag = result[@"isError"];
    if (![result[@"content"] isKindOfClass:NSArray.class] ||
        ![result[@"structuredContent"] isKindOfClass:NSDictionary.class] ||
        ![flag isKindOfClass:NSNumber.class] ||
        CFGetTypeID((__bridge CFTypeRef)flag) != CFBooleanGetTypeID()) return NO;
    if ([flag boolValue]) {
        id error = result[@"structuredContent"][@"error"];
        if (![error isKindOfClass:NSString.class] || ![error length]) return NO;
    }
    return YES;
}
