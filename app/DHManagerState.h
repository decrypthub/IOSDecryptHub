#pragma once
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>

static inline BOOL DHManagerStrictBool(id value) {
    return [value isKindOfClass:NSNumber.class] &&
        CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID();
}

static inline BOOL DHManagerDeviceResponseIsValid(id value, NSString *requestID) {
    if (![value isKindOfClass:NSDictionary.class]) return NO;
    NSDictionary *response = value;
    if (![response[@"protocol"] isEqual:@"idh.device/1"] ||
        ![response[@"requestId"] isEqual:requestID] || !DHManagerStrictBool(response[@"ok"])) return NO;
    if ([response[@"ok"] boolValue]) return response.count == 4 && !response[@"error"] && [response[@"data"] isKindOfClass:NSDictionary.class];
    if (response.count != 4 || response[@"data"]) return NO;
    NSDictionary *error = response[@"error"];
    return [error isKindOfClass:NSDictionary.class] &&
        [error[@"code"] isKindOfClass:NSString.class] && [error[@"code"] length] &&
        [error[@"message"] isKindOfClass:NSString.class];
}

static inline BOOL DHManagerCatalogueIsValid(NSDictionary *value) {
    if (![value isKindOfClass:NSDictionary.class] ||
        ![value[@"apps"] isKindOfClass:NSArray.class] || ![value[@"scope"] isKindOfClass:NSArray.class]) return NO;
    NSMutableSet *bundles = [NSMutableSet set];
    for (id raw in value[@"apps"]) {
        if (![raw isKindOfClass:NSDictionary.class]) return NO;
        NSString *bundle = raw[@"bundleId"];
        if (![bundle isKindOfClass:NSString.class] || !bundle.length || [bundles containsObject:bundle] ||
            ![raw[@"name"] isKindOfClass:NSString.class] || !DHManagerStrictBool(raw[@"running"])) return NO;
        [bundles addObject:bundle];
    }
    NSMutableSet *scope = [NSMutableSet set];
    for (id bundle in value[@"scope"]) {
        if (![bundle isKindOfClass:NSString.class] || ![bundle length] || [scope containsObject:bundle]) return NO;
        [scope addObject:bundle];
    }
    return YES;
}

static inline NSString *DHManagerRuntimeText(BOOL allowed, BOOL running, NSDictionary *presence) {
    if (presence.count) return allowed ? @"引擎已登记" : @"已关闭后续注入 · 引擎仍驻留";
    if (running) return allowed ? @"运行中 · 尚未确认引擎" : @"运行中 · 未允许注入";
    return allowed ? @"已启用 · 下次启动生效" : @"未运行";
}

static inline NSArray<NSString *> *DHManagerProcessGenerations(NSArray *processes) {
    NSMutableSet *unique = [NSMutableSet set];
    for (NSDictionary *process in processes) {
        NSString *value = [process isKindOfClass:NSDictionary.class] ? process[@"processGeneration"] : nil;
        if ([value isKindOfClass:NSString.class] && value.length) [unique addObject:value];
    }
    return [[unique allObjects] sortedArrayUsingSelector:@selector(compare:)];
}
