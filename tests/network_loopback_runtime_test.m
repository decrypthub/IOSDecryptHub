#define main idh_original_lan_host_unused_main
#include "network_capture_lan_runtime_test.m"
#undef main
@interface IDHNetworkOwnedFixture(OwnAppLoopback)
+ (NSString *)startLoopbackFixture;
+ (NSString *)loopbackFixtureResult;
@end
int main(int argc,const char **argv){@autoreleasepool{
    if(argc!=2)return 64;events=[NSMutableArray new];dh_capture_init();install_body_stream_hooks();install_urlsession_hook();install_websocket_hooks();
    printf("START_LOOPBACK %s\n",[IDHNetworkOwnedFixture startLoopbackFixture].UTF8String);fflush(stdout);NSDictionary *result=nil;
    for(unsigned tick=0;tick<180;tick++){NSString *text=[IDHNetworkOwnedFixture loopbackFixtureResult];result=[NSJSONSerialization JSONObjectWithData:[text dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];if([result[@"state"]isEqual:@"complete"])break;[NSThread sleepForTimeInterval:1];}
    NSMutableArray *rows=[NSMutableArray new];@synchronized(events){for(DHLogEntry *entry in events){NSMutableDictionary *row=[@{@"algorithm":entry.algorithm?:@"",@"operation":entry.operation?:@"",@"detail":entry.detail?:@"",@"payload":entry.eventPayload?:@{},@"inLen":@(entry.input.length),@"outLen":@(entry.output.length)}mutableCopy];if(entry.input)row[@"inputHex"]=hex(entry.input);if(entry.output)row[@"outputHex"]=hex(entry.output);[rows addObject:row];}}
    NSData *json=[NSJSONSerialization dataWithJSONObject:@{@"result":result?:@{},@"events":rows} options:NSJSONWritingPrettyPrinted error:NULL];if(![json writeToFile:@(argv[1]) options:NSDataWritingAtomic error:NULL])return 74;
    BOOL passed=[result[@"receipt"][@"ok"]boolValue]&&[result[@"serverStopped"]boolValue];printf("OWN_APP_LOOPBACK_IO %s serverStopped=%s events=%lu\n",passed?"PASS":"FAIL",[result[@"serverStopped"]boolValue]?"true":"false",(unsigned long)rows.count);return passed?0:1;
}}
