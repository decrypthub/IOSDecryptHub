#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#include <math.h>

// Read-only, bounded App history. No session lifecycle or target-side mutation.
static inline NSDictionary *DHHistoryReadRequest(NSString *bundle, NSNumber *before) {
    NSMutableDictionary *arguments = [@{@"bundle_id":bundle, @"limit":@100} mutableCopy];
    if (before.unsignedLongLongValue) arguments[@"before"] = before;
    return @{@"action":@"read", @"tool":@"read_app_events", @"arguments":arguments};
}

static inline BOOL DHHistoryPageIsValid(NSDictionary *page, NSString *bundle) {
    if (![page isKindOfClass:NSDictionary.class] || ![page[@"ok"] isKindOfClass:NSNumber.class] ||
        CFGetTypeID((__bridge CFTypeRef)page[@"ok"]) != CFBooleanGetTypeID() || ![page[@"ok"] boolValue] ||
        ![page[@"events"] isKindOfClass:NSArray.class] || [page[@"events"] count] > 100 ||
        ![page[@"summary"] isKindOfClass:NSDictionary.class] ||
        ![page[@"summary"][@"bundleId"] isEqual:bundle]) return NO;
    uint64_t previous = 0;
    for (id event in page[@"events"]) {
        if (![event isKindOfClass:NSDictionary.class] ||
            ![event[@"seq"] isKindOfClass:NSNumber.class]) return NO;
        NSNumber *sequence = event[@"seq"];
        double value = sequence.doubleValue;
        if (CFGetTypeID((__bridge CFTypeRef)sequence) == CFBooleanGetTypeID() || !isfinite(value) ||
            value <= 0 || value > 9007199254740991.0 || floor(value) != value || sequence.unsignedLongLongValue <= previous) return NO;
        previous = sequence.unsignedLongLongValue;
    }
    NSArray *events = page[@"events"];
    if (events.count && (![page[@"oldestSeq"] isEqual:events.firstObject[@"seq"]] ||
                         ![page[@"latestSeq"] isEqual:events.lastObject[@"seq"]])) return NO;
    return YES;
}

static inline NSNumber *DHHistoryOlderCursor(NSDictionary *page) {
    NSNumber *oldest = page[@"oldestSeq"];
    return [page[@"hasOlder"] boolValue] && [oldest isKindOfClass:NSNumber.class] &&
        oldest.unsignedLongLongValue ? oldest : nil;
}
