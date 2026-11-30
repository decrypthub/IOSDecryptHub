#pragma once
#import <Foundation/Foundation.h>
#import "DHDeviceClient.h"

static inline BOOL DHManagerCatalogueIsValid(NSDictionary *value) {
    if (![value isKindOfClass:NSDictionary.class] ||
        ![value[@"apps"] isKindOfClass:NSArray.class] || ![value[@"scope"] isKindOfClass:NSArray.class]) return NO;
    NSMutableSet *bundles = [NSMutableSet set];
    for (id raw in value[@"apps"]) {
        if (![raw isKindOfClass:NSDictionary.class]) return NO;
        NSString *bundle = raw[@"bundleId"];
        if (![bundle isKindOfClass:NSString.class] || !bundle.length || [bundles containsObject:bundle] ||
            ![raw[@"name"] isKindOfClass:NSString.class] || !DHDeviceStrictBool(raw[@"running"])) return NO;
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
