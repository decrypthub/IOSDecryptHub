// Executes actual production ObjC forwarding IMPs against owned local readers
// and controlled completions. NOT fishhook import-slot or iOS/LAN acceptance.
#import <Foundation/Foundation.h>
#include <assert.h>
#include "../src/hooks/behavior/hook_network.m"
static NSMutableArray<DHLogEntry *> *events;
__thread int dh_in_hook;
@implementation DHLogEntry
@end
@implementation DHLogStore
+ (instancetype)shared {static DHLogStore *s;static dispatch_once_t once;dispatch_once(&once,^{s=[DHLogStore new];});return s;}
- (void)append:(DHLogEntry *)entry {@synchronized(events){[events addObject:entry];}}
- (void)replaceNetworkEntry:(DHLogEntry *)old with:(DHLogEntry *)next {@synchronized(events){NSUInteger i=[events indexOfObjectIdenticalTo:old];if(i==NSNotFound)[events addObject:next];else events[i]=next;}}
@end
NSString *DHCallStackFiltered(void){return @"owned-network-runtime";}
NSString *DHTimestampNow(void){return @"owned-network-runtime";}
#ifndef DH_NETWORK_REAL_REBIND
int rebind_symbols(struct rebinding r[],size_t n){(void)r;(void)n;return 0;}
#endif
void dh_dlsym_register_rebindings(const struct rebinding *r,size_t n){(void)r;(void)n;}
void dh_health_hook_fail(int board,const char *name){fprintf(stderr,"hook_fail %d %s\n",board,name);}
void dh_diag_append(int board,const char *level,const char *message){(void)board;(void)level;(void)message;}
#include "network_no_inline_fixture.inc"

@interface DHNOwnedShortStream:NSInputStream
@property(strong) NSData *owned;
@property NSUInteger position;
@property NSUInteger reads;
@property NSUInteger opens;
@property NSUInteger closes;
@property NSUInteger failAt;
@end
@implementation DHNOwnedShortStream
- (instancetype)init {if((self=[super init]))_failAt=NSUIntegerMax;return self;}
- (void)open {self.opens++;}
- (void)close {self.closes++;}
- (NSInteger)read:(uint8_t *)buffer maxLength:(NSUInteger)maximum {
    self.reads++;errno=EAGAIN;if(self.position>=self.failAt)return -1;
    NSUInteger count=MIN((NSUInteger)2,MIN(maximum,self.owned.length-self.position));
    if(count)memcpy(buffer,(const uint8_t *)self.owned.bytes+self.position,count);self.position+=count;return (NSInteger)count;
}
- (NSError *)streamError {return self.position>=self.failAt?[NSError errorWithDomain:@"IDHOwnedStream" code:37 userInfo:nil]:nil;}
@end
@interface DHNOwnedChildStream:DHNOwnedShortStream
@end
@implementation DHNOwnedChildStream
- (NSInteger)read:(uint8_t *)buffer maxLength:(NSUInteger)maximum {return [super read:buffer maxLength:maximum];}
@end
@interface DHNOwnedWS:NSObject
@property(copy) DHWSErrorCompletion pendingSend;
@property(copy) DHWSErrorCompletion pendingPing;
@property(copy) DHWSMessageCompletion pendingReceive;
@property NSUInteger sends;
@end
@implementation DHNOwnedWS
- (void)sendMessage:(NSURLSessionWebSocketMessage *)message completionHandler:(DHWSErrorCompletion)completion {(void)message;self.sends++;self.pendingSend=completion;}
- (void)receiveMessageWithCompletionHandler:(DHWSMessageCompletion)completion {self.pendingReceive=completion;}
- (void)sendPingWithPongReceiveHandler:(DHWSErrorCompletion)completion {self.pendingPing=completion;}
@end
@interface DHNOwnedChildWS:DHNOwnedWS
@end
@implementation DHNOwnedChildWS
- (void)sendMessage:(NSURLSessionWebSocketMessage *)message completionHandler:(DHWSErrorCompletion)completion {[super sendMessage:message completionHandler:completion];}
@end
static void check(BOOL value,const char *name){if(!value){fprintf(stderr,"FAIL %s\n",name);abort();}printf("PASS %s\n",name);}
static DHNOwnedShortStream *stream(Class cls,NSString *text) {DHNOwnedShortStream *s=[cls new];s.owned=[text dataUsingEncoding:NSUTF8StringEncoding];return s;}
static NSDictionary *snapshot(DHNetSnap *snap,NSData **bytes) {NSString *note=nil;return dh_net_stream_snapshot(snap.streamBody,bytes,&note);}
static void drain(NSInputStream *s) {uint8_t bytes[7];[s open];while([s read:bytes maxLength:sizeof(bytes)]>0){}[s close];}

int main(void){@autoreleasepool{
    events=[NSMutableArray new];dh_capture_init();
    DHNOwnedShortStream *s=stream(DHNOwnedShortStream.class,@"IDH_STREAM_BYTES");
    NSMutableURLRequest *request=[NSMutableURLRequest requestWithURL:[NSURL URLWithString:@"http://owned.fixture/stream"]];request.HTTPMethod=@"POST";request.HTTPBodyStream=s;
    DHNetSnap *snap=dh_snap_from_request(request,nil);
    check(s.reads==0&&s.opens==0&&s.closes==0&&request.HTTPBodyStream==s,"attach_never_reads_opens_closes_or_replaces_original");
    uint8_t buffer[7];[s open];NSInteger n=[s read:buffer maxLength:sizeof(buffer)];check(n==2&&errno==EAGAIN&&s.reads==1,"original_short_return_errno_and_exactly_once_preserved");
    while([s read:buffer maxLength:sizeof(buffer)]>0){}[s close];NSData *prefix=nil;NSDictionary *result=snapshot(snap,&prefix),*first=[result[@"attempts"]firstObject];
    check([prefix isEqual:s.owned]&&[first[@"observedBytes"]unsignedIntegerValue]==s.owned.length&&[first[@"eofObserved"]boolValue]&&[first[@"closedObserved"]boolValue],"actual_short_reads_match_stream_bytes_eof_close");
    int known=0;check(dh_capture_original_ready("-[NSInputStream read:maxLength:]",&known)&&known,"read_readiness_uses_registered_actual_original_IMP");
    DHNOwnedShortStream *retry=stream(DHNOwnedChildStream.class,@"RETRY_DIFFERENT");retry.failAt=2;dh_net_track_body_stream(snap,retry,@"owned-new-body-stream",YES);drain(retry);result=snapshot(snap,&prefix);NSDictionary *last=[result[@"attempts"]lastObject];
    check([prefix isEqual:[@"RE"dataUsingEncoding:NSUTF8StringEncoding]]&&[last[@"observedBytes"]intValue]==2&&[last[@"readError"]boolValue]&&[last[@"errorCode"]intValue]==37,"retry_subclass_super_not_double_counted_and_partial_error_preserved");
    check([result[@"selectedAttempt"]intValue]==2&&[result[@"attempts"]count]==2,"retry_latest_body_not_concatenated_with_initial_attempt");
    retry.failAt=NSUIntegerMax;retry.position=0;drain(retry);result=snapshot(snap,&prefix);last=[result[@"attempts"]lastObject];
    check([prefix isEqual:retry.owned]&&[last[@"source"]isEqual:@"original-stream-reopen"]&&[last[@"observedBytes"]unsignedIntegerValue]==retry.owned.length&&[result[@"selectedAttempt"]intValue]==3,"same_original_stream_reopen_starts_independent_attempt_not_concatenation");
    for(unsigned i=0;i<6;i++){DHNOwnedShortStream *next=stream(DHNOwnedShortStream.class,@"bounded");dh_net_track_body_stream(snap,next,@"bounded-retry",YES);drain(next);}
    result=snapshot(snap,&prefix);check([result[@"attempts"]count]==4&&[result[@"attemptsDropped"]intValue]==5,"retry_metadata_bounded_four_attempts");
    NSMutableData *large=[NSMutableData dataWithLength:100000];memset(large.mutableBytes,0xa7,large.length);NSInputStream *foundation=[NSInputStream inputStreamWithData:large];DHNetSnap *largeSnap=[DHNetSnap new];dh_net_track_body_stream(largeSnap,foundation,@"Foundation-data-stream",NO);drain(foundation);result=snapshot(largeSnap,&prefix);last=[result[@"attempts"]lastObject];
    check(prefix.length==DH_NET_STREAM_PREVIEW_MAX&&[last[@"observedBytes"]intValue]==100000&&[last[@"truncated"]boolValue],"actual_Foundation_stream_bounded_prefix_and_full_observed_length");
    const UInt8 raw[]="IDH_CF_STREAM";CFReadStreamRef cf=CFReadStreamCreateWithBytesNoCopy(kCFAllocatorDefault,raw,sizeof(raw)-1,kCFAllocatorNull);DHNetSnap *cfSnap=[DHNetSnap new];dh_net_track_body_stream(cfSnap,(__bridge NSInputStream *)cf,@"CFReadStream",NO);orig_dh_CFReadStreamRead=CFReadStreamRead;orig_dh_CFReadStreamOpen=CFReadStreamOpen;orig_dh_CFReadStreamClose=CFReadStreamClose;assert(hooked_dh_CFReadStreamOpen(cf));
    while(hooked_dh_CFReadStreamRead(cf,buffer,sizeof(buffer))>0){}hooked_dh_CFReadStreamClose(cf);result=snapshot(cfSnap,&prefix);CFRelease(cf);
    check([prefix isEqual:[NSData dataWithBytes:raw length:sizeof(raw)-1]]&&[[result[@"attempts"]lastObject][@"observedBytes"]intValue]==sizeof(raw)-1,"real_CFReadStream_return_bytes_recorded_without_ObjC_double_count");
    DHNOwnedShortStream *interrupted=stream(DHNOwnedShortStream.class,@"PRIVATE_OFF_BYTES");DHNetSnap *interruptedSnap=[DHNetSnap new];dh_net_track_body_stream(interruptedSnap,interrupted,@"epoch",NO);[interrupted open];[interrupted read:buffer maxLength:2];dh_capture_set_operation(DH_OP_NETWORK_HTTP,0);[interrupted read:buffer maxLength:2];dh_capture_set_operation(DH_OP_NETWORK_HTTP,1);[interrupted read:buffer maxLength:2];result=snapshot(interruptedSnap,&prefix);
    check([result[@"captureInterrupted"]boolValue]&&prefix.length==2,"epoch_change_no_disabled_or_cross_epoch_stitching");
    dh_net_stream_finish(interruptedSnap.streamBody,[NSError errorWithDomain:NSURLErrorDomain code:NSURLErrorCancelled userInfo:nil]);result=snapshot(interruptedSnap,&prefix);check([result[@"outcome"]isEqual:@"cancelled"],"real_cancel_error_is_cancelled_not_success");
    DHNOwnedWS *ws=[DHNOwnedWS new];dh_net_install_ws_for_task(ws);__block unsigned callbacks=0;NSUInteger before=events.count;
    [ws sendMessage:[[NSURLSessionWebSocketMessage alloc]initWithData:[NSData dataWithBytes:"\0\xff"length:2]] completionHandler:^(NSError *e){check(e.code==19,"send_error_forwarded_unchanged");callbacks++;}];
    check(events.count==before&&ws.sends==1,"WS_send_not_success_before_real_completion");
    ws.pendingSend([NSError errorWithDomain:@"IDHOwnedWS" code:19 userInfo:nil]);DHLogEntry *entry=events.lastObject;
    check(callbacks==1&&[entry.eventPayload[@"outcome"]isEqual:@"error"]&&[entry.eventPayload[@"kind"]isEqual:@"binary"]&&entry.input.length==2&&[entry.eventPayload[@"source"][@"concreteClass"]isEqual:@"DHNOwnedWS"],"WS_failed_send_binary_original_callback_and_concrete_source");
    [ws receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage *message,NSError *e){check(message!=nil&&!e,"empty_text_forwarded_unchanged");callbacks++;}];ws.pendingReceive([[NSURLSessionWebSocketMessage alloc]initWithString:@""],nil);entry=events.lastObject;
    check([entry.eventPayload[@"messagePresent"]boolValue]&&[entry.eventPayload[@"kind"]isEqual:@"text"]&&entry.output!=nil&&entry.output.length==0,"WS_empty_text_is_real_zero_length_message");
    [ws receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage *message,NSError *e){check(!message&&e.code==23,"receive_error_forwarded_unchanged");callbacks++;}];ws.pendingReceive(nil,[NSError errorWithDomain:@"IDHOwnedWS" code:23 userInfo:nil]);entry=events.lastObject;
    check(![entry.eventPayload[@"messagePresent"]boolValue]&&[entry.eventPayload[@"outcome"]isEqual:@"error"]&&!entry.output,"WS_receive_failure_not_a_message_or_handshake");
    [ws sendMessage:[[NSURLSessionWebSocketMessage alloc]initWithString:@"nil-completion"]completionHandler:nil];entry=events.lastObject;
    check(ws.pendingSend==nil&&[entry.eventPayload[@"phase"]isEqual:@"attempt"]&&[entry.eventPayload[@"outcome"]isEqual:@"unknown"],"WS_nil_completion_unchanged_and_unconfirmed_attempt");
    [ws sendMessage:[[NSURLSessionWebSocketMessage alloc]initWithString:@"old-epoch"]completionHandler:^(NSError *e){(void)e;callbacks++;}];before=events.count;dh_capture_set_operation(DH_OP_NETWORK_WEBSOCKET,0);dh_capture_set_operation(DH_OP_NETWORK_WEBSOCKET,1);ws.pendingSend(nil);
    check(events.count==before&&callbacks==4,"WS_cross_epoch_callback_forwarded_without_payload");
    DHNOwnedChildWS *child=[DHNOwnedChildWS new];dh_net_install_ws_for_task(child);before=events.count;[child sendMessage:[[NSURLSessionWebSocketMessage alloc]initWithString:@"child-super"]completionHandler:^(NSError *e){(void)e;}];child.pendingSend(nil);
    check(events.count==before+1&&child.sends==1,"WS_concrete_override_super_forwarded_and_logged_once");
    puts("PRODUCTION_OBJC_WRAPPER_TESTS_PASS (not iOS import-slot/LAN acceptance)");
}return 0;}
