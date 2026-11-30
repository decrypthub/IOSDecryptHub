// Real public CFReadStreamGetBuffer call, production fishhook import rebinding.
// Compile with DH_NETWORK_REAL_REBIND and src/core/fishhook.c on macOS.
// The same probe builds against the baseline source: it must report a missing
// consumed-byte observation rather than changing the stream to pass the test.
#define main idh_network_controlled_runtime_unused_main
#include "network_capture_runtime_test.m"
#undef main
int main(void){@autoreleasepool{
    events=[NSMutableArray new];dh_capture_init();install_body_stream_hooks();
    const UInt8 original[]="IDH_OWNED_CF_GET_BUFFER_consumed_bytes";
    CFReadStreamRef stream=CFReadStreamCreateWithBytesNoCopy(kCFAllocatorDefault,original,sizeof(original)-1,kCFAllocatorNull);
    DHNetSnap *snap=[DHNetSnap new];dh_net_track_body_stream(snap,(__bridge NSInputStream *)stream,@"owned-original-CFReadStreamGetBuffer",NO);
    CFReadStreamOpen(stream);CFIndex length=-91;const UInt8 *buffer=CFReadStreamGetBuffer(stream,7,&length);
    BOOL originalPreserved=buffer&&length==7&&!memcmp(buffer,original,7);
    UInt8 remaining[128]={0};CFIndex rest=CFReadStreamRead(stream,remaining,sizeof(remaining));
    BOOL positionPreserved=rest==(CFIndex)sizeof(original)-1-7&&!memcmp(remaining,original+7,(size_t)MAX(rest,0));
    NSData *prefix=nil;NSDictionary *result=snapshot(snap,&prefix);NSDictionary *attempt=[result[@"attempts"]lastObject];
    BOOL observed=[prefix isEqual:[NSData dataWithBytes:original length:sizeof(original)-1]]&&[attempt[@"observedBytes"]unsignedIntegerValue]==sizeof(original)-1;
    printf("ORIGINAL_BUFFER pointer=%s length=%ld remaining=%ld position=%s\n",originalPreserved?"PASS":"FAIL",(long)length,(long)rest,positionPreserved?"PASS":"FAIL");
    printf("CONSUMED_BYTES_CAPTURE %s observed=%llu expected=%lu prefix=%lu\n",observed?"PASS":"FAIL",[attempt[@"observedBytes"]unsignedLongLongValue],(unsigned long)sizeof(original)-1,(unsigned long)prefix.length);
    CFReadStreamClose(stream);CFRelease(stream);return originalPreserved&&positionPreserved&&observed?0:1;
}}
