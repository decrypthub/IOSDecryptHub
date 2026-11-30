#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import "../src/core/log_store.h"
#import "../src/core/dh_spoof.h"
#include "../src/core/dh_capture.h"
#include <assert.h>
static NSUInteger events;
@implementation DHLogEntry
@end
@implementation DHLogStore
+ (instancetype)shared {static DHLogStore *s;static dispatch_once_t once;dispatch_once(&once,^{s=[DHLogStore new];});return s;}
- (void)append:(DHLogEntry *)entry {assert(entry);events++;}
@end
NSString *DHTimestampNow(void) {return @"fixture";}
NSString *DHCallStackFiltered(void) {return @"fixture";}
@interface UIDevice:NSObject
+ (instancetype)currentDevice;
- (NSString *)name;
- (NSString *)systemVersion;
- (NSUUID *)identifierForVendor;
@end
@implementation UIDevice
+ (instancetype)currentDevice {static UIDevice *d;static dispatch_once_t once;dispatch_once(&once,^{d=[UIDevice new];});return d;}
- (NSString *)name {return @"real-device";}
- (NSString *)systemVersion {return @"16.2";}
- (NSUUID *)identifierForVendor {return [[NSUUID alloc] initWithUUIDString:@"00000000-0000-4000-8000-000000000001"];}
@end
static id lateInstance;
static id lateShared(__unused id self,__unused SEL cmd) {return lateInstance;}
static id lateAdID(__unused id self,__unused SEL cmd) {return [[NSUUID alloc] initWithUUIDString:@"00000000-0000-4000-8000-000000000002"];}
static id foreignName(__unused id self,__unused SEL cmd) {return @"foreign-owner";}
static NSMutableDictionary *copy(id value) {NSData *d=[NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];return [NSJSONSerialization JSONObjectWithData:d options:NSJSONReadingMutableContainers error:NULL];}
int main(void) {@autoreleasepool {
 dh_capture_init();dh_spoof_init();UIDevice *device=UIDevice.currentDevice;Method method=class_getInstanceMethod(UIDevice.class,@selector(name));IMP original=method_getImplementation(method);
 dh_install_spoof_objc_hooks();assert(method_getImplementation(method)==original && [device.name isEqual:@"real-device"]);
 NSMutableDictionary *profile=copy(dh_spoof_snapshot());profile[@"device"][@"on"]=@YES;profile[@"device"][@"device_name"]=@"changed-device";profile[@"device"][@"idfa"]=@"00000000-0000-4000-8000-000000000003";
 dh_spoof_import(profile);dh_install_spoof_objc_hooks();assert([device.name isEqual:@"changed-device"]);IMP ours=method_getImplementation(method);assert(ours!=original);
 for(int i=0;i<100;i++)dh_install_spoof_objc_hooks();assert([device.name isEqual:@"changed-device"] && method_getImplementation(method)==ours);
 Class late=objc_allocateClassPair(NSObject.class,"ASIdentifierManager",0);assert(late);class_addMethod(object_getClass(late),@selector(sharedManager),(IMP)lateShared,"@@:");class_addMethod(late,@selector(advertisingIdentifier),(IMP)lateAdID,"@@:");objc_registerClassPair(late);lateInstance=[late new];
 dh_install_spoof_objc_hooks();NSUUID *(*getID)(id,SEL)=(void *)method_getImplementation(class_getInstanceMethod(late,@selector(advertisingIdentifier)));assert([[getID(lateInstance,@selector(advertisingIdentifier)) UUIDString] isEqual:@"00000000-0000-4000-8000-000000000003"]);
 dh_capture_set_operation(DH_OP_ENV_SYSTEM,0);NSUInteger before=events;assert([device.name isEqual:@"changed-device"] && events==before);
 profile[@"device"][@"on"]=@NO;dh_spoof_import(profile);dh_install_spoof_objc_hooks();assert([device.name isEqual:@"real-device"]);
 profile[@"device"][@"on"]=@YES;dh_spoof_import(profile);method_setImplementation(method,(IMP)foreignName);dh_install_spoof_objc_hooks();assert([device.name isEqual:@"foreign-owner"]);method_setImplementation(method,original);
 puts("PASS real ObjC swizzles: default-off non-intrusive, enable after init,100 safe retries, late framework, capture/effect separation, off restores values, foreign IMP not overwritten; physical uninstall not claimed");
 }return 0;}
