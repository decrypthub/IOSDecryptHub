// macOS-only real NSURLSession/CFNetwork/LAN test. This is NOT iOS sandbox,
// fishhook import-slot or physical-device acceptance. Production ObjC IMPs run.
#import <Foundation/Foundation.h>
#include "../src/hooks/behavior/hook_network.m"
#import "network_owned_fixture.h"

static NSMutableArray<DHLogEntry *> *events;
__thread int dh_in_hook;
@implementation DHLogEntry
@end
@implementation DHLogStore
+ (instancetype)shared {static DHLogStore *s;static dispatch_once_t once;dispatch_once(&once,^{s=[DHLogStore new];});return s;}
- (void)append:(DHLogEntry *)entry {@synchronized(events){[events addObject:entry];}}
- (void)replaceNetworkEntry:(DHLogEntry *)old with:(DHLogEntry *)next {@synchronized(events){NSUInteger i=[events indexOfObjectIdenticalTo:old];if(i==NSNotFound)[events addObject:next];else events[i]=next;}}
@end
NSString *DHCallStackFiltered(void){return @"owned-network-real-LAN-host";}
NSString *DHTimestampNow(void){return @"owned-network-real-LAN-host";}
#ifndef DH_NETWORK_REAL_REBIND
int rebind_symbols(struct rebinding r[],size_t n){(void)r;(void)n;return 0;}
#endif
void dh_dlsym_register_rebindings(const struct rebinding *r,size_t n){(void)r;(void)n;}
void dh_health_hook_fail(int board,const char *name){fprintf(stderr,"hook_fail %d %s\n",board,name);}
void dh_diag_append(int board,const char *level,const char *message){(void)board;(void)level;(void)message;}
#include "network_no_inline_fixture.inc"
static NSString *hex(NSData *data){NSMutableString *s=[NSMutableString new];for(NSUInteger i=0;i<data.length;i++)[s appendFormat:@"%02x",((uint8_t*)data.bytes)[i]];return s;}
int main(int argc,const char **argv){@autoreleasepool{
    if(argc!=3){fprintf(stderr,"usage: network_capture_lan_runtime_test HTTP_BASE_URL OUTPUT_JSON\n");return 64;}
    events=[NSMutableArray new];dh_capture_init();install_body_stream_hooks();install_urlsession_hook();install_websocket_hooks();
    NSString *started=[IDHNetworkOwnedFixture startFixture:@(argv[1])];printf("START %s\n",started.UTF8String);fflush(stdout);
    NSDictionary *result=nil;
    for(unsigned tick=0;tick<180;tick++){
        NSString *text=[IDHNetworkOwnedFixture fixtureResult];result=[NSJSONSerialization JSONObjectWithData:[text dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
        if([result[@"state"]isEqual:@"complete"])break;
        [NSThread sleepForTimeInterval:1];
    }
    NSMutableArray *rows=[NSMutableArray new];@synchronized(events){for(DHLogEntry *entry in events){
        NSMutableDictionary *row=[@{@"algorithm":entry.algorithm?:@"",@"operation":entry.operation?:@"",@"detail":entry.detail?:@"",@"payload":entry.eventPayload?:@{},@"inLen":@(entry.input.length),@"outLen":@(entry.output.length)}mutableCopy];
        if(entry.input)row[@"inputHex"]=hex(entry.input);if(entry.output)row[@"outputHex"]=hex(entry.output);[rows addObject:row];
    }}
    NSDictionary *output=@{@"boundary":@"macOS production ObjC methods; not iOS fishhook/sandbox/device acceptance",@"result":result?:@{},@"events":rows};
    NSData *data=[NSJSONSerialization dataWithJSONObject:output options:NSJSONWritingPrettyPrinted error:NULL];
    if(![data writeToFile:@(argv[2]) options:NSDataWritingAtomic error:NULL])return 74;
    NSDictionary *receipt=result[@"receipt"];printf("REAL_LAN_FIXTURE_IO %s events=%lu\n",[receipt[@"ok"]boolValue]?"PASS":"FAIL",(unsigned long)rows.count);
    return [result[@"state"]isEqual:@"complete"]&&[receipt[@"ok"]boolValue]?0:1;
}}
