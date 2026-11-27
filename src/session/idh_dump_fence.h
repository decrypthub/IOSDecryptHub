#pragma once
#import <Foundation/Foundation.h>

// Shared request validation only. Provenance must be supplied by the actual
// Agent response, never reconstructed from this caller-controlled selector.
static inline BOOL IDHIsDumpRoute(NSString *path) {
    return [path isEqual:@"/api/dump"] || [path hasPrefix:@"/api/dump/"];
}

static inline NSDictionary *IDHDumpFenceQuery(NSString *query) {
    NSString *generation = nil;
    NSUInteger count = 0;
    for (NSString *part in [query componentsSeparatedByString:@"&"]) {
        NSRange split = [part rangeOfString:@"="];
        NSString *key = (split.location == NSNotFound ? part : [part substringToIndex:split.location]).stringByRemovingPercentEncoding;
        if (![key isEqual:@"processGeneration"]) continue;
        count++;
        if (split.location != NSNotFound)
            generation = [part substringFromIndex:NSMaxRange(split)].stringByRemovingPercentEncoding;
    }
    if (!count) return @{@"ok":@NO,@"error":@"process_generation_required"};
    if (count != 1 || generation.length != 36 || ![[NSUUID alloc] initWithUUIDString:generation])
        return @{@"ok":@NO,@"error":@"invalid_arguments"};
    return @{@"ok":@YES,@"processGeneration":generation.lowercaseString};
}
