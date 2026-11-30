#import "dh_capture_schema.h"
#include "dh_capture.h"

NSArray<NSString *> *DHCaptureGroupKeys(void) {
    static NSArray *keys; static dispatch_once_t once;
    dispatch_once(&once, ^{ const char *names[] = DH_CAPTURE_SUB_NAMES; NSMutableArray *a = [NSMutableArray new];
        for (int i = 0; i < DH_CAP_SUB_COUNT; i++) [a addObject:@(names[i])]; keys = [a copy]; });
    return keys;
}

NSArray<NSString *> *DHCaptureDigestKeys(void) {
    static NSArray *keys; static dispatch_once_t once;
    dispatch_once(&once, ^{ const char *names[] = DH_CAPTURE_DIGEST_NAMES; NSMutableArray *a = [NSMutableArray new];
        for (int i = 0; i < DH_DIGEST_COUNT; i++) [a addObject:@(names[i])]; keys = [a copy]; });
    return keys;
}

NSArray<NSDictionary *> *DHCaptureCatalogue(void) {
    static NSArray *catalogue; static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray *titles = @[@"摘要",@"HMAC",@"对称加密",@"非对称加密",@"密钥派生",@"文件打开",@"文件写入",@"文件读取",@"内存映射",@"文件删除",@"文件重命名",@"动态加载",@"动态符号",@"OpenSSL EVP",@"Keychain",@"环境探测",@"网络"];
        NSMutableArray *groups=[NSMutableArray new]; NSMutableDictionary *byKey=[NSMutableDictionary new];
        [DHCaptureGroupKeys() enumerateObjectsUsingBlock:^(NSString *key, NSUInteger i, BOOL *stop) {
            (void)stop; NSMutableDictionary *group=[@{@"id":key,@"title":titles[i],@"methods":[NSMutableArray new],
                @"leaves":[NSMutableArray new],@"hotApply":@YES,@"bindingEvidence":@"declared"} mutableCopy];
            if ([key hasPrefix:@"FILE_"] || [key isEqual:@"NETWORK"]) group[@"dependencies"]=@[@"close"];
            byKey[key]=group; [groups addObject:group];
        }];
        for (NSString *name in DHCaptureDigestKeys()) {
            NSString *symbol=[@"CC_" stringByAppendingString:name];
            NSArray *methods=@[symbol,[symbol stringByAppendingString:@"_Init"],[symbol stringByAppendingString:@"_Update"],[symbol stringByAppendingString:@"_Final"]];
            [byKey[@"DIGEST"][@"leaves"] addObject:@{@"id":name,@"title":name,@"methods":methods}];
            [byKey[@"DIGEST"][@"methods"] addObjectsFromArray:methods];
        }
#define DH_CATALOGUE_LEAF(ID, GROUP, TITLE, METHODS) { \
            NSArray *methods=[@(METHODS) componentsSeparatedByString:@"|"]; \
            [byKey[@(#GROUP)][@"leaves"] addObject:@{@"id":@(#ID),@"title":@(TITLE),@"methods":methods}]; \
            [byKey[@(#GROUP)][@"methods"] addObjectsFromArray:methods]; \
        }
        DH_CAPTURE_OPERATION_LIST(DH_CATALOGUE_LEAF)
#undef DH_CATALOGUE_LEAF
        for (NSMutableDictionary *group in groups) group[@"methods"]=[[NSOrderedSet orderedSetWithArray:group[@"methods"]] array];
        NSData *json=[NSJSONSerialization dataWithJSONObject:groups options:0 error:NULL];
        catalogue=[NSJSONSerialization JSONObjectWithData:json options:0 error:NULL];
    }); return catalogue;
}

NSDictionary *DHCaptureDefaultPolicy(void) {
    NSMutableDictionary *groups=[NSMutableDictionary new];
    for (NSDictionary *group in DHCaptureCatalogue()) {
        NSMutableDictionary *leaves=[NSMutableDictionary new];
        for (NSDictionary *leaf in group[@"leaves"]) leaves[leaf[@"id"]]=@YES;
        groups[group[@"id"]]=@{@"enabled":@YES,@"leaves":leaves};
    }
    return @{@"groups":groups};
}
static BOOL exact(id value, NSArray *keys) {
    return [value isKindOfClass:NSDictionary.class] && [value count] == keys.count &&
        [[NSSet setWithArray:[value allKeys]] isEqual:[NSSet setWithArray:keys]];
}
static BOOL flag(id value) {
    return [value isKindOfClass:NSNumber.class] && CFGetTypeID((__bridge CFTypeRef)value)==CFBooleanGetTypeID();
}
NSDictionary *DHCaptureValidatePolicy(id value) {
    if (!exact(value,@[@"groups"]) || !exact(value[@"groups"],DHCaptureGroupKeys())) return nil;
    for (NSDictionary *group in DHCaptureCatalogue()) {
        id selected=value[@"groups"][group[@"id"]]; NSMutableArray *keys=[NSMutableArray new];
        for (NSDictionary *leaf in group[@"leaves"]) [keys addObject:leaf[@"id"]];
        if (!exact(selected,@[@"enabled",@"leaves"]) || !flag(selected[@"enabled"]) || !exact(selected[@"leaves"],keys)) return nil;
        for (NSString *key in keys) if (!flag(selected[@"leaves"][key])) return nil;
    }
    NSData *data=[NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];
    return data ? [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL] : nil;
}

NSDictionary *DHCaptureValidateBindings(id report) {
    if(![report isKindOfClass:NSDictionary.class] || [report count]>256)return nil;
    NSMutableDictionary *checked=[NSMutableDictionary new];
    for(id key in report) if([key isKindOfClass:NSString.class] && [key length]>0 && [key length]<=200 &&
        [report[key] isKindOfClass:NSNumber.class] && CFGetTypeID((__bridge CFTypeRef)report[key])==CFBooleanGetTypeID())checked[key]=report[key];
    return [checked copy];
}
