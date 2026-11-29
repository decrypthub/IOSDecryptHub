#pragma once
#import <Foundation/Foundation.h>

// One allowlist for the daemon proxy AND receiving Agent fence. Adding another
// internal resource here automatically requires a generation/receipt on both
// ends; device REST and the independently flagged TrollStore are not included.
static inline BOOL IDHProcessHTTPResourceAllowed(NSString *path, NSString *method) {
    if ([method isEqual:@"POST"]) return [path isEqual:@"/api/dump"];
    if (![method isEqual:@"GET"]) return NO;
    return [@[@"/api/files",@"/api/files/preview",@"/api/files/download",
              @"/api/symbols",@"/api/symbols/images",@"/api/dump/images",
              @"/api/dump/status",@"/api/dump/download",@"/api/dump/image"] containsObject:path];
}

static inline BOOL IDHIsProcessHTTPResource(NSString *path) {
    return IDHProcessHTTPResourceAllowed(path,@"GET") || IDHProcessHTTPResourceAllowed(path,@"POST");
}

// Dump's public operation requires its explicit artifact generation. App-level
// Files/Symbols may bind a unique live process in the daemon. Internally every
// resource request requires its bound generation, with no unbound fallback.
static inline BOOL IDHIsDumpRoute(NSString *path) {
    return [path isEqual:@"/api/dump"] || [path hasPrefix:@"/api/dump/"];
}

static inline NSDictionary *IDHProcessResourceFenceQuery(NSString *query, BOOL required) {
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
    if (!count) return required ? @{@"ok":@NO,@"error":@"process_generation_required"} : @{@"ok":@YES};
    if (count != 1 || generation.length != 36 || ![[NSUUID alloc] initWithUUIDString:generation])
        return @{@"ok":@NO,@"error":@"invalid_arguments"};
    return @{@"ok":@YES,@"processGeneration":generation.lowercaseString};
}

// Preserve all other raw query bytes, including path/limit/binding tokens.
// This selector is routing input, never proof of the actual receiving source.
static inline NSString *IDHProcessResourceBoundQuery(NSString *query, NSString *generation) {
    NSMutableArray *parts=[NSMutableArray new];
    for (NSString *part in [query componentsSeparatedByString:@"&"]) {
        if (!part.length && !query.length) continue;
        NSRange split=[part rangeOfString:@"="];
        NSString *key=(split.location==NSNotFound?part:[part substringToIndex:split.location]).stringByRemovingPercentEncoding;
        if (![key isEqual:@"processGeneration"]) [parts addObject:part];
    }
    [parts addObject:[@"processGeneration=" stringByAppendingString:generation]];
    return [parts componentsJoinedByString:@"&"];
}
