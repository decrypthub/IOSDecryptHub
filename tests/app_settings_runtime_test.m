#import <Foundation/Foundation.h>
#import "../src/core/log_store.h"
#import "../src/core/dh_app_settings_schema.h"
#import "../src/core/dh_app_settings_runtime.h"
#import "../src/core/dh_capture_schema.h"
#import "../src/core/dh_noise.h"
#import "../src/core/dh_spoof.h"
#include "../src/core/dh_capture.h"
#include <assert.h>
// Logging queue and ObjC installer are fixtures. Capture/noise/spoof configuration/schema/runtime are real modules.
void dh_install_spoof_objc_hooks(void) {}
static NSUInteger maxEntries=2000;static unsigned long long maxFileBytes=50ULL*1024*1024;
@implementation DHLogStore
+ (instancetype)shared {static DHLogStore *store;static dispatch_once_t once;dispatch_once(&once,^{store=[DHLogStore new];});return store;}
- (NSUInteger)maxPerCategory {return maxEntries;}
- (void)setMaxPerCategory:(NSUInteger)value {maxEntries=value;}
- (unsigned long long)maxLogFileBytes {return maxFileBytes;}
- (void)setMaxLogFileBytes:(unsigned long long)value {maxFileBytes=value;}
@end
static NSMutableDictionary *copy(id value) {NSData *d=[NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];return [NSJSONSerialization JSONObjectWithData:d options:NSJSONReadingMutableContainers error:NULL];}
int main(void) {@autoreleasepool {
 dh_capture_init();dh_noise_init();dh_spoof_init();NSDictionary *defaults=DHAppSettingsDefault();assert([DHAppSettingsRuntimeSnapshot() isEqual:defaults]);
 NSMutableDictionary *next=copy(defaults);next[@"noise"][@"crypto"][@"patterns"]=@[@"独立噪声"];
 next[@"spoof"][@"jb"][@"on"]=@NO;next[@"spoof"][@"device"][@"on"]=@YES;next[@"spoof"][@"device"][@"device_name"]=@"测试设备";
 next[@"logging"][@"maxEntries"]=@100;next[@"logging"][@"maxFileBytes"]=@4096;
 next[@"capture"][@"groups"][@"HMAC"][@"leaves"][@"HMAC_STREAM"]=@NO;
 NSDictionary *applied=DHAppSettingsApplyRuntime(next);assert([applied[@"ok"] boolValue]);assert([DHAppSettingsRuntimeSnapshot() isEqual:next]);
 assert(!dh_capture_operation_enabled(DH_OP_HMAC_STREAM));assert(dh_capture_operation_enabled(DH_OP_HMAC_ONESHOT));
 assert(!dh_spoof_jb_on());assert([dh_spoof_device_value(@"device_name") isEqual:@"测试设备"]);assert(dh_noise_matches_for_board(DHNoiseBoardCrypto,@"独立噪声"));
 for(int i=0;i<DH_OPERATION_COUNT;i++) {
  NSMutableDictionary *one=copy(defaults);NSString *parent=@(dh_capture_sub_name(dh_capture_operation_parent(i))),*key=@(dh_capture_operation_name(i));
  one[@"capture"][@"groups"][parent][@"leaves"][key]=@NO;assert([DHAppSettingsApplyRuntime(one)[@"ok"] boolValue]);
  for(int j=0;j<DH_OPERATION_COUNT;j++) assert(dh_capture_operation_enabled(j)==(j!=i));
 }
 NSDictionary *before=DHAppSettingsRuntimeSnapshot();NSMutableDictionary *bad=copy(defaults);bad[@"noise"][@"sys"][@"enabled"]=@1;
 assert(![DHAppSettingsApplyRuntime(bad)[@"ok"] boolValue]);assert([DHAppSettingsRuntimeSnapshot() isEqual:before]);
 assert([DHAppSettingsApplyRuntime(defaults)[@"ok"] boolValue]);assert([DHAppSettingsRuntimeSnapshot() isEqual:defaults]);
 puts("PASS complete runtime roundtrip: real capture/noise/spoof modules, all40 operation mappings, unchanged defaults, invalid input no partial mutation; logging queue and ObjC installer are fixtures, not device acceptance");
 }return 0;}
