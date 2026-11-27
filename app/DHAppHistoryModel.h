#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#include <math.h>

// Classification by metadata, not proof of the caller's identity. Display only.
static inline BOOL DHHistoryIsToolProbe(NSDictionary *event) {
    NSString *algorithm = [event[@"algorithm"] isKindOfClass:NSString.class] ? [event[@"algorithm"] lowercaseString] : @"";
    NSString *detail = [event[@"detail"] isKindOfClass:NSString.class] ? event[@"detail"] : @"";
    NSInteger category = [event[@"category"] integerValue];
    if (category == 6 && [algorithm isEqual:@"socket"] && [event[@"operation"] isEqual:@"connect"])
        return [detail rangeOfString:@"^fd=[0-9]+ (127\\.0\\.0\\.1|\\[::1\\]):8088([[:space:]]|$)" options:NSRegularExpressionSearch].location != NSNotFound;
    if ((category != 4 && category != 5) || ![@[@"access",@"stat",@"lstat",@"open",@"openat"] containsObject:algorithm]) return NO;
    for (NSString *path in @[@"/var/jb/usr/lib/IOSDecryptHub/config",@"/private/var/db/idhjd-v1",@"/var/db/idhjd-v1",@"/rootfs/private/var/db/idhjd-v1"])
        if ([detail isEqual:path] || [detail hasPrefix:[path stringByAppendingString:@"/"]]) return YES;
    return NO;
}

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

// Page position uses raw page bounds, so display grouping cannot erase it.
static inline NSString *DHHistoryPagePosition(NSDictionary *page, NSUInteger pageNumber) {
    NSUInteger number = MAX((NSUInteger)1, pageNumber);
    if (![page[@"events"] count]) return [NSString stringWithFormat:@"第%lu页 · 暂无记录", (unsigned long)number];
    return [NSString stringWithFormat:@"第%lu页 · #%@–#%@", (unsigned long)number, page[@"oldestSeq"], page[@"latestSeq"]];
}
