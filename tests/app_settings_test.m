#import <Foundation/Foundation.h>
#import "../daemon/idh_app_settings.h"
#import "../src/core/dh_app_settings_schema.h"
#import "../src/core/dh_capture_schema.h"
#include "../src/core/dh_capture.h"
#include <assert.h>
static NSMutableDictionary *copy(id value) {NSData *data=[NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];return [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:NULL];}
static NSDictionary *request(NSString *revision,NSDictionary *settings,NSArray *generations) {return @{@"revision":revision,@"settings":settings,@"processGenerations":generations};}
int main(int argc,char **argv) {assert(argc==2);@autoreleasepool {
 NSString *path=@(argv[1]),*bundle=@"com.idh.fixture",*g1=@"00000000-0000-4000-8000-000000000001",*g2=@"00000000-0000-4000-8000-000000000002";
 [NSFileManager.defaultManager removeItemAtPath:path error:NULL];
 NSDictionary *defaults=DHAppSettingsDefault();assert(DHAppSettingsValidate(defaults));assert(DHCaptureGroupKeys().count==17 && DH_OPERATION_COUNT==40);
 NSMutableSet *identifiers=[NSMutableSet new];
 for(NSUInteger i=0;i<100;i++) {
  NSDictionary *generated=DHDeviceProfileGenerate(),*profile=generated[@"profile"];assert([generated[@"ok"] boolValue] && profile.count==6 && !profile[@"on"]);
  NSMutableDictionary *next=copy(defaults);[next[@"spoof"][@"device"] addEntriesFromDictionary:profile];assert(DHAppSettingsValidate(next));assert(![next[@"spoof"][@"device"][@"on"] boolValue]);
  assert(![identifiers containsObject:profile[@"idfv"]] && ![profile[@"idfv"] isEqual:profile[@"idfa"]]);[identifiers addObject:profile[@"idfv"]];
  NSDictionary *pairs=@{@"iPhone16,1":@"D83AP",@"iPhone14,7":@"D27AP",@"iPhone14,5":@"D17AP"};assert([pairs[profile[@"hw_machine"]] isEqual:profile[@"hw_model"]]);assert([profile[@"os_version"] isEqual:@"18.2.1"]);
  assert([next[@"capture"] isEqual:defaults[@"capture"]] && [next[@"noise"] isEqual:defaults[@"noise"]] && [next[@"logging"] isEqual:defaults[@"logging"]]);
 }
 puts("PASS100 generated device drafts: coherent pairs/UUIDs/current-schema; never enables or changes other sections");
 NSUInteger leaves=0;for(NSDictionary *group in DHCaptureCatalogue()) {assert([group[@"leaves"] count]>0);leaves+=[group[@"leaves"] count];}assert(leaves==48);
 NSMutableDictionary *draft=copy(defaults);draft[@"capture"][@"groups"][@"HMAC"][@"leaves"][@"HMAC_STREAM"]=@NO;
 draft[@"capture"][@"groups"][@"HMAC"][@"enabled"]=@NO;assert(DHAppSettingsValidate(draft));
 draft[@"capture"][@"groups"][@"HMAC"][@"enabled"]=@YES;assert(![draft[@"capture"][@"groups"][@"HMAC"][@"leaves"][@"HMAC_STREAM"] boolValue]);
 for(NSString *section in @[@"capture",@"noise",@"spoof",@"logging"]) {NSMutableDictionary *bad=copy(defaults);[bad removeObjectForKey:section];assert(!DHAppSettingsValidate(bad));}
 NSMutableDictionary *bad=copy(defaults);bad[@"schemaVersion"]=@1;assert(!DHAppSettingsValidate(bad));bad[@"schemaVersion"]=@YES;assert(!DHAppSettingsValidate(bad));
 bad=copy(defaults);bad[@"capture"][@"groups"][@"HMAC"][@"enabled"]=@1;assert(!DHAppSettingsValidate(bad));
 bad=copy(defaults);[bad[@"capture"][@"groups"][@"HMAC"][@"leaves"] removeObjectForKey:@"HMAC_STREAM"];assert(!DHAppSettingsValidate(bad));
 bad=copy(defaults);bad[@"capture"]=@{@"schemaVersion":@1,@"groups":@{},@"digests":@{}};assert(!DHAppSettingsValidate(bad));
 bad=copy(defaults);bad[@"noise"][@"crypto"][@"patterns"]=@[@"same",@"same"];assert(!DHAppSettingsValidate(bad));
 bad=copy(defaults);bad[@"noise"][@"sys"][@"enabled"]=@0;assert(!DHAppSettingsValidate(bad));
 bad=copy(defaults);bad[@"spoof"][@"device"][@"idfv"]=@"not-uuid";assert(!DHAppSettingsValidate(bad));
 bad=copy(defaults);bad[@"logging"][@"maxEntries"]=@1.5;assert(!DHAppSettingsValidate(bad));bad[@"logging"][@"maxEntries"]=@0;assert(!DHAppSettingsValidate(bad));
 bad=copy(defaults);bad[@"logging"][@"maxFileBytes"]=@2048;assert(!DHAppSettingsValidate(bad));
 bad=copy(defaults);bad[@"extra"]=@YES;assert(!DHAppSettingsValidate(bad));
 bad=copy(defaults);NSMutableArray *many=[NSMutableArray new];for(int i=0;i<100;i++)[many addObject:[NSString stringWithFormat:@"%d-%@",i,[@"中" stringByPaddingToLength:300 withString:@"中" startingAtIndex:0]]];bad[@"noise"][@"crypto"][@"patterns"]=many;assert(!DHAppSettingsValidate(bad));
 draft[@"noise"][@"crypto"][@"patterns"]=@[@"独立规则"];
 NSDictionary *imported=DHAppSettingsImportSections(defaults,draft,@[@"capture"]);assert([imported[@"capture"] isEqual:draft[@"capture"]] && [imported[@"noise"] isEqual:defaults[@"noise"]]);
 assert(!DHAppSettingsImportSections(defaults,draft,@[@"capture",@"capture"]));assert(!DHAppSettingsImportSections(defaults,draft,@[@"unknown"]));assert(!DHAppSettingsImportSections(defaults,@{@"schemaVersion":@1},@[@"capture"]));
 IDHAppSettings *store=[[IDHAppSettings alloc] initWithPath:path];NSDictionary *initial=[store snapshotForBundle:bundle processes:@[]];assert([initial[@"revision"] isEqual:@"0"] && [initial[@"settings"] isEqual:defaults] && [initial[@"status"] isEqual:@"offline"]);
 NSDictionary *saved=[store updateForBundle:bundle request:request(@"0",draft,@[]) processes:@[]];assert([saved[@"ok"] boolValue] && ![saved[@"revision"] isEqual:@"0"]);NSString *revision=saved[@"revision"];
 NSDictionary *conflict=[store updateForBundle:bundle request:request(@"0",defaults,@[]) processes:@[]];assert([conflict[@"error"] isEqual:@"revision_conflict"] && [conflict[@"settings"] isEqual:draft]);
 store=[[IDHAppSettings alloc] initWithPath:path];assert([[[store deliveryForBundle:bundle] objectForKey:@"settings"] isEqual:draft]);
 NSDictionary *process=@{@"pid":@123,@"processGeneration":g1,@"agentBuild":@"fixture",@"appSettings":draft,@"appSettingsRevision":revision};
 assert([[[store snapshotForBundle:bundle processes:@[process]] objectForKey:@"status"] isEqual:@"applied"]);
 NSMutableDictionary *wrong=copy(process);wrong[@"appSettingsRevision"]=@"old";assert([[[store snapshotForBundle:bundle processes:@[wrong]] objectForKey:@"status"] isEqual:@"pending"]);
 wrong=copy(process);wrong[@"appSettings"]=defaults;assert([[[store snapshotForBundle:bundle processes:@[wrong]] objectForKey:@"status"] isEqual:@"pending"]);
 assert([[[store updateForBundle:bundle request:request(revision,defaults,@[]) processes:@[process]] objectForKey:@"error"] isEqual:@"stale_generation"]);
 wrong=copy(process);wrong[@"processGeneration"]=g2;
 assert([[[store updateForBundle:bundle request:request(revision,defaults,@[g1]) processes:@[wrong]] objectForKey:@"error"] isEqual:@"stale_generation"]);
 assert(([[[store updateForBundle:bundle request:request(revision,defaults,@[g1]) processes:@[process,wrong]] objectForKey:@"error"] isEqual:@"stale_generation"]));
 NSDictionary *both=[store updateForBundle:bundle request:request(revision,defaults,@[g2,g1]) processes:@[process,wrong]];assert([both[@"ok"] boolValue] && [both[@"status"] isEqual:@"pending"]);
 IDHAppSettings *unwritable=[[IDHAppSettings alloc] initWithPath:[path stringByAppendingPathComponent:@"missing/settings.json"]];assert(![[unwritable updateForBundle:bundle request:request(@"0",draft,@[]) processes:@[]][@"ok"] boolValue]);
 [@"{broken" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];store=[[IDHAppSettings alloc] initWithPath:path];assert([[[store snapshotForBundle:bundle processes:@[]] objectForKey:@"error"] isEqual:@"app_settings_storage_error"]);
 assert(![[store updateForBundle:bundle request:request(@"0",draft,@[]) processes:@[]][@"ok"] boolValue]);
 [NSFileManager.defaultManager removeItemAtPath:path error:NULL];
 puts("PASS complete schema2:17 parents/48 leaves; strict types/fields/size, no old shape, selective import, CAS persistence/reload/conflict, exact process-set fencing/actual acknowledgements, storage failure");
}return 0;}
