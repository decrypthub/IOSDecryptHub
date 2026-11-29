#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include "../src/core/dh_capture_bindings.h"
#import "../src/core/dh_capture_schema.h"
#include <assert.h>
static void *first,*second,*objcOriginal,*extras[300];static int calls;
int rebind_symbols(struct rebinding entries[],size_t count){assert(count==1);calls++;*entries[0].replaced=(void *)0x1234;return -17;}
@interface DHReceiptFixture:NSObject
- (void)resume;
@end
@implementation DHReceiptFixture
- (void)resume {}
@end
int main(void){@autoreleasepool{
 int known=99;assert(!dh_capture_original_ready("CCHmac",&known) && !known);
 struct rebinding recipe={"CCHmac",(void *)0x5678,&first};assert(DHRebindCaptureSymbols(&recipe,1)==-17 && calls==1);
 assert(dh_capture_original_ready("CCHmac",&known) && known);assert(dh_capture_record_original("CCHmac",&second));assert(!dh_capture_original_ready("CCHmac",&known) && known);
 second=(void *)0x9012;assert(dh_capture_original_ready("CCHmac",&known));size_t count=dh_capture_original_count();for(int i=0;i<1000;i++)assert(dh_capture_record_original("CCHmac",&second));assert(dh_capture_original_count()==count);
 assert(dh_capture_record_original("-[NSURLSessionTask resume]",&objcOriginal));NSDictionary *before=DHCaptureRuntimeBindings();assert(before[@"-[NSURLSessionTask resume]"] && ![before[@"-[NSURLSessionTask resume]"] boolValue]);
 objcOriginal=(void *)method_getImplementation(class_getInstanceMethod(DHReceiptFixture.class,@selector(resume)));NSDictionary *report=DHCaptureRuntimeBindings();assert([report[@"CCHmac"] boolValue] && [report[@"-[NSURLSessionTask resume]"] boolValue]);
 for(NSNumber *flag in report.allValues)assert(CFGetTypeID((__bridge CFTypeRef)flag)==CFBooleanGetTypeID());assert([DHCaptureValidateBindings(report) isEqual:report]);
 // Reproduce the original producer/consumer mismatch: a boxed C comparison is a number, not a JSON boolean.
 NSDictionary *numeric=@{@"CCHmac":@(first!=NULL)};assert([DHCaptureValidateBindings(numeric) count]==0);assert([DHCaptureValidateBindings(@{@"CCHmac":@NO}) count]==1);
 assert(!DHCaptureValidateBindings(@[]));assert(!dh_capture_record_original(NULL,&first) && !dh_capture_record_original("",&first) && !dh_capture_record_original("bad",NULL));
 for(int i=0;i<300;i++){char name[40];snprintf(name,sizeof(name),"fixture_%d",i);dh_capture_record_original(name,&extras[i]);}
 assert(dh_capture_original_count()==256 && dh_capture_original_overflow()>0);assert(dh_capture_record_original("CCHmac",&first));assert(dh_capture_original_ready("CCHmac",&known));assert(DHCaptureRuntimeBindings().count==2);
 puts("PASS real receipt registry/schema/runtime snapshot: strict JSON booleans, numeric producer regression, actual recipe return unchanged, duplicate shared slots, late originals, real ObjC original IMP, bounded capacity/no fabricated unknowns; not import-slot coverage");
}return 0;}
