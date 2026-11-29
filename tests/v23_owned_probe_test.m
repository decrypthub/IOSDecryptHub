// Tests only the newly added owned-input lifetime, not V23 capture gates.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <assert.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

@interface IDHV23OwnedFixture : NSObject
+ (NSString *)fixtureVersion;
+ (NSString *)initializeOwnedInputs;
+ (NSString *)ownedInputsJSON;
@end

static NSDictionary *decode(NSString *value) {
    NSDictionary *object=[NSJSONSerialization JSONObjectWithData:[value dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
    assert([object isKindOfClass:NSDictionary.class]);return object;
}
static uintptr_t address(NSDictionary *receipt, NSString *key) {
    return (uintptr_t)strtoull([receipt[key][@"address"] UTF8String],NULL,0);
}

int main(void) {
    __weak id weakObject=nil;
    __weak NSData *weakData=nil;
    uintptr_t firstObject=0,firstData=0;
    @autoreleasepool {
        assert([[IDHV23OwnedFixture fixtureVersion] isEqual:@"v23-owned-2"]);
        NSDictionary *before=decode([IDHV23OwnedFixture ownedInputsJSON]);
        assert(![before[@"initialized"] boolValue] && !before[@"object"] && !before[@"data"]);
        puts("BEFORE_INITIALIZE initialized=false no input address exposed");
        NSDictionary *receipt=decode([IDHV23OwnedFixture initializeOwnedInputs]);
        assert([receipt[@"initialized"] boolValue] && [receipt[@"pid"] intValue]==getpid());
        assert([receipt[@"processGeneration"] isEqual:@"unavailable-host-runtime-fixture"]);
        firstObject=address(receipt,@"object");firstData=address(receipt,@"data");
        assert(firstObject && firstData);
        weakObject=(__bridge id)(void *)firstObject;weakData=(__bridge NSData *)(void *)firstData;
        assert([NSStringFromClass(object_getClass(weakObject)) isEqual:@"IDHV23OwnedProbe"]);
        assert([receipt[@"object"][@"expectedIvars"] isEqual:receipt[@"object"][@"actualIvars"]]);
        printf("INITIALIZED pid=%d object+NSData strongly owned, actual addresses recorded in JSON\n",getpid());
    }
    // Only weak test references cross this boundary. The fixture's strong
    // statics, rather than an autorelease or a leaked allocation, keep them live.
    for(int i=0;i<1000;i++) {@autoreleasepool{(void)[[NSString stringWithFormat:@"pressure-%d",i] dataUsingEncoding:NSUTF8StringEncoding];}}
    @autoreleasepool {
        assert(weakObject && weakData);
        NSDictionary *receipt=decode([IDHV23OwnedFixture ownedInputsJSON]);
        assert(firstObject==address(receipt,@"object") && firstData==address(receipt,@"data"));
        Ivar count=class_getInstanceVariable(object_getClass(weakObject),"_v23Count");
        Ivar label=class_getInstanceVariable(object_getClass(weakObject),"_v23Label");
        assert(count && label);
        int actual=0;memcpy(&actual,(const char *)(__bridge void *)weakObject+ivar_getOffset(count),sizeof(actual));
        assert(actual==230028 && [object_getIvar(weakObject,label) isEqual:@"IDH_V23_OWNED_OBJECT_20261128"]);
        const char expected[]="IDH_V23_OWNED_DATA_20261128\n";
        assert(sizeof(expected)-1==28);
        assert(weakData.length==sizeof(expected)-1 && !memcmp(weakData.bytes,expected,sizeof(expected)-1));
        assert([weakObject valueForKey:@"_v23Data"]==weakData);
        assert([receipt[@"data"][@"length"] unsignedIntegerValue]==sizeof(expected)-1);
        assert([decode([IDHV23OwnedFixture initializeOwnedInputs]) isEqual:receipt]);
        printf("AFTER_AUTORELEASE object+NSData same addresses, int=230028 NSString=exact data=%luB exact\n",(unsigned long)(sizeof(expected)-1));
        puts("PASS newly owned ARC-static inputs survive autorelease pools; no user objects, files, keychain, sockets or settings accessed; NOT iOS RPC acceptance");
    }
    return 0;
}
