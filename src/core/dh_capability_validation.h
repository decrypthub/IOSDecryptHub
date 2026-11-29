#pragma once
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#include <math.h>
#import "../session/idh_capability_result.h"

// The schema vocabulary used by the device's actual operation catalogue. No
// remote refs, executable validators, UI adapters or external dependencies.
static inline NSDictionary *IDHCapabilityStrictSchema(NSDictionary *schema) {
    NSMutableDictionary *out=[schema mutableCopy];
    if ([schema[@"properties"] isKindOfClass:NSDictionary.class]) {
        NSMutableDictionary *properties=[NSMutableDictionary new];
        for (NSString *key in schema[@"properties"])
            properties[key]=IDHCapabilityStrictSchema(schema[@"properties"][key]);
        out[@"properties"]=properties;
        if (!schema[@"additionalProperties"]) out[@"additionalProperties"]=@NO;
    }
    if ([schema[@"items"] isKindOfClass:NSDictionary.class])
        out[@"items"]=IDHCapabilityStrictSchema(schema[@"items"]);
    for (NSString *key in @[@"anyOf",@"oneOf",@"allOf"]) {
        if (![schema[key] isKindOfClass:NSArray.class]) continue;
        NSMutableArray *parts=[NSMutableArray new];
        for (NSDictionary *part in schema[key]) [parts addObject:IDHCapabilityStrictSchema(part)];
        out[key]=parts;
    }
    return [out copy];
}

static inline NSDictionary *IDHCapabilitySchemaProblem(NSString *path, NSString *reason) {
    return @{@"path":path?:@"$",@"message":reason?:@"invalid argument"};
}

static inline NSDictionary *IDHCapabilityCheckSchema(id value, NSDictionary *schema,
    NSString *path, unsigned depth, unsigned *remaining) {
    if (depth>24 || !*remaining) return IDHCapabilitySchemaProblem(path,@"argument validation budget exceeded");
    --*remaining;
    id type=schema[@"type"];
    BOOL boolean=[value isKindOfClass:NSNumber.class] && CFGetTypeID((__bridge CFTypeRef)value)==CFBooleanGetTypeID();
    BOOL number=[value isKindOfClass:NSNumber.class] && !boolean && isfinite([value doubleValue]);
    if ([type isKindOfClass:NSString.class]) {
        BOOL correct=[type isEqual:@"object"]?[value isKindOfClass:NSDictionary.class]:
            [type isEqual:@"array"]?[value isKindOfClass:NSArray.class]:
            [type isEqual:@"string"]?[value isKindOfClass:NSString.class]:
            [type isEqual:@"boolean"]?boolean:
            [type isEqual:@"number"]?number:
            [type isEqual:@"integer"]?(number && floor([value doubleValue])==[value doubleValue]):
            [type isEqual:@"null"]?(value==NSNull.null):NO;
        if (!correct) return IDHCapabilitySchemaProblem(path,[NSString stringWithFormat:@"expected %@",type]);
    }
    if ([schema[@"enum"] isKindOfClass:NSArray.class] && ![schema[@"enum"] containsObject:value])
        return IDHCapabilitySchemaProblem(path,@"value is not in the declared enum");
    if (number) {
        double n=[value doubleValue];
        if ((schema[@"minimum"] && n<[schema[@"minimum"] doubleValue]) ||
            (schema[@"maximum"] && n>[schema[@"maximum"] doubleValue]))
            return IDHCapabilitySchemaProblem(path,@"number is outside the declared bounds");
    }
    if ([value isKindOfClass:NSString.class]) {
        NSData *utf8=[value dataUsingEncoding:NSUTF8StringEncoding];
        if (!utf8) return IDHCapabilitySchemaProblem(path,@"string is not valid UTF-8");
        NSUInteger count=[value lengthOfBytesUsingEncoding:NSUTF32LittleEndianStringEncoding]/4;
        if ((schema[@"minLength"] && count<[schema[@"minLength"] unsignedIntegerValue]) ||
            (schema[@"maxLength"] && count>[schema[@"maxLength"] unsignedIntegerValue]))
            return IDHCapabilitySchemaProblem(path,@"string is outside the declared length bounds");
        if ([schema[@"pattern"] isKindOfClass:NSString.class]) {
            NSRegularExpression *pattern=[NSRegularExpression regularExpressionWithPattern:schema[@"pattern"] options:0 error:NULL];
            if (!pattern || ![pattern firstMatchInString:value options:0 range:NSMakeRange(0,[value length])])
                return IDHCapabilitySchemaProblem(path,@"string does not match the declared pattern");
        }
    }
    if ([value isKindOfClass:NSDictionary.class]) {
        for (NSString *key in schema[@"required"])
            if (!value[key]) return IDHCapabilitySchemaProblem([path stringByAppendingFormat:@".%@",key],@"required argument is missing");
        NSDictionary *properties=schema[@"properties"];
        for (NSString *key in value) {
            NSDictionary *child=properties[key];
            if (!child && [schema[@"additionalProperties"] isEqual:@NO])
                return IDHCapabilitySchemaProblem([path stringByAppendingFormat:@".%@",key],@"unknown argument");
            if (!child && [schema[@"additionalProperties"] isKindOfClass:NSDictionary.class]) child=schema[@"additionalProperties"];
            if (child) {
                NSDictionary *error=IDHCapabilityCheckSchema(value[key],child,[path stringByAppendingFormat:@".%@",key],depth+1,remaining);
                if (error) return error;
            }
        }
    }
    if ([value isKindOfClass:NSArray.class]) {
        NSUInteger count=[value count];
        if ((schema[@"minItems"] && count<[schema[@"minItems"] unsignedIntegerValue]) ||
            (schema[@"maxItems"] && count>[schema[@"maxItems"] unsignedIntegerValue]))
            return IDHCapabilitySchemaProblem(path,@"array is outside the declared item bounds");
        if ([schema[@"uniqueItems"] boolValue]) {
            NSMutableSet *seen=[NSMutableSet new];
            for (id item in value) { if ([seen containsObject:item]) return IDHCapabilitySchemaProblem(path,@"array items must be unique"); [seen addObject:item]; }
        }
        if ([schema[@"items"] isKindOfClass:NSDictionary.class])
            for (NSUInteger i=0;i<count;i++) {
                NSDictionary *error=IDHCapabilityCheckSchema(value[i],schema[@"items"],[path stringByAppendingFormat:@"[%lu]",(unsigned long)i],depth+1,remaining);
                if (error) return error;
            }
    }
    for (NSString *key in @[@"anyOf",@"oneOf",@"allOf"]) {
        if (![schema[key] isKindOfClass:NSArray.class]) continue;
        NSUInteger valid=0;
        for (NSDictionary *part in schema[key]) {
            if (!IDHCapabilityCheckSchema(value,part,path,depth+1,remaining)) valid++;
        }
        if (([key isEqual:@"anyOf"] && !valid) || ([key isEqual:@"oneOf"] && valid!=1) ||
            ([key isEqual:@"allOf"] && valid!=[schema[key] count]))
            return IDHCapabilitySchemaProblem(path,[NSString stringWithFormat:@"argument does not satisfy %@",key]);
    }
    return nil;
}

static inline NSDictionary *IDHCapabilityArgumentError(id arguments, NSDictionary *schema) {
    unsigned remaining=4096;
    return IDHCapabilityCheckSchema(arguments,schema,@"$",0,&remaining);
}

// Only explicit capability/RPC execution uses this boundary. Natural Hook
// forwarding and its caller's exception behavior are deliberately untouched.
// Call inside the actual worker block, not around dispatch_sync on another thread.
static inline NSDictionary *IDHCapabilityExecuteSafely(NSString *operation, NSDictionary *(^work)(void)) {
    @try { return work(); }
    @catch (id exception) {
        NSString *name=[exception isKindOfClass:NSException.class]?[exception name]:NSStringFromClass([exception class]);
        NSString *reason=[exception isKindOfClass:NSException.class]?[exception reason]:@"non-NSException Objective-C exception";
        return IDHCapabilityError(@"operation_exception",@{@"operation":operation?:@"",@"exception":name?:@"unknown",@"message":reason?:@"operation raised"});
    }
}
