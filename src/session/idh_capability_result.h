#pragma once
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>

// Domain result; deliberately independent of any external tool/UI protocol.
static inline NSDictionary *IDHCapabilityError(NSString *code, NSDictionary *details) {
    NSString *name = [code isKindOfClass:NSString.class] && code.length ? code : @"operation_failed";
    NSString *message = [details[@"message"] isKindOfClass:NSString.class] ? details[@"message"] : name;
    NSMutableDictionary *error = [@{@"code":name, @"message":message} mutableCopy];
    if ([details isKindOfClass:NSDictionary.class] && details.count && [NSJSONSerialization isValidJSONObject:details])
        error[@"details"] = details;
    return @{@"ok":@NO, @"error":error};
}
static inline NSDictionary *IDHCapabilitySuccess(NSDictionary *data) {
    if (![data isKindOfClass:NSDictionary.class] || ![NSJSONSerialization isValidJSONObject:data])
        return IDHCapabilityError(@"serialization_failed", nil);
    return @{@"ok":@YES, @"data":data};
}
static inline BOOL IDHCapabilityResultIsValid(id raw) {
    if (![raw isKindOfClass:NSDictionary.class]) return NO;
    NSDictionary *value = raw; id flag = value[@"ok"];
    if (![flag isKindOfClass:NSNumber.class] || CFGetTypeID((__bridge CFTypeRef)flag) != CFBooleanGetTypeID()) return NO;
    if ([flag boolValue])
        return value.count == 2 && [value[@"data"] isKindOfClass:NSDictionary.class] && [NSJSONSerialization isValidJSONObject:value];
    NSDictionary *error = value[@"error"];
    if (value.count != 2 || ![error isKindOfClass:NSDictionary.class] || error.count < 2 || error.count > 3 ||
        ![error[@"code"] isKindOfClass:NSString.class] || ![error[@"code"] length] ||
        ![error[@"message"] isKindOfClass:NSString.class] ||
        (error[@"details"] && ![error[@"details"] isKindOfClass:NSDictionary.class])) return NO;
    for (NSString *key in error) if (![@[@"code",@"message",@"details"] containsObject:key]) return NO;
    return [NSJSONSerialization isValidJSONObject:value];
}
