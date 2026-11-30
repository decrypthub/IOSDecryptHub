// Test-only owned, strongly retained input. Include in exactly one .m file.
// Not part of any production target and never discovers third-party objects.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>

@interface IDHOwnedHandlerInput : NSObject {
@public
    NSData *_payload;
    NSString *_label;
    NSInteger _counter;
}
+ (instancetype)sharedInstance;
+ (NSString *)prepareFixture;
+ (NSString *)manifestJSON;
+ (NSString *)cleanupFixture;
@end

@implementation IDHOwnedHandlerInput
+ (instancetype)sharedInstance {
    static IDHOwnedHandlerInput *value;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ value = [self new]; });
    return value;
}
+ (NSString *)prepareFixture {
    IDHOwnedHandlerInput *value = [self sharedInstance];
    const unsigned char bytes[] = {0x49,0x44,0x48,0x2d,0x50,0x33,0x30,0x00,0x41,0xff};
    value->_payload = [NSData dataWithBytes:bytes length:sizeof(bytes)];
    value->_label = @"IDH_PHASE30_SYNTHETIC";
    value->_counter = 30;
    return [self manifestJSON];
}
+ (NSString *)manifestJSON {
    IDHOwnedHandlerInput *value = [self sharedInstance];
    NSDictionary *manifest = @{
        @"class": @"IDHOwnedHandlerInput",
        @"object": [NSString stringWithFormat:@"0x%llx",(unsigned long long)(uintptr_t)(__bridge void *)value],
        @"payloadIvar": @"_payload", @"payloadHex": @"4944482d5033300041ff",
        @"payloadBytes": @(value->_payload.length), @"label": value->_label ?: @"",
        @"exportName": @"idh_phase30_owned_input_20261128.bin",
        @"lifetime": @"strong singleton until this test process exits",
    };
    NSData *json = [NSJSONSerialization dataWithJSONObject:manifest options:NSJSONWritingSortedKeys error:NULL];
    return [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding];
}
+ (NSString *)cleanupFixture {
    IDHOwnedHandlerInput *value = [self sharedInstance];
    value->_payload = nil; value->_label = nil; value->_counter = 0;
    // Export deletion is the driver's responsibility, on its exact returned
    // test-owned path after comparing the ten expected bytes. No path scan.
    return @"owned payload released; singleton retained; no files touched";
}
@end
