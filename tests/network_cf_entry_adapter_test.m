// Host-only typed-registry seam: executes the exact registered production C
// relay and original trampoline slot, but DOES NOT patch CF code with Dobby.
// Same source/input compiles against baseline, modified and restored source.
#define DH_NETWORK_REAL_ADAPTER 1
#define main idh_network_controlled_runtime_unused_main
#include "network_capture_runtime_test.m"
#undef main
#import <dlfcn.h>
static CFIndex (*rawRead)(CFReadStreamRef,UInt8*,CFIndex);
static const UInt8 *(*rawBuffer)(CFReadStreamRef,CFIndex,CFIndex*);
static void *registeredRead,*registeredBuffer;
static unsigned callsRead,callsBuffer,installs;
static BOOL failInstall;
static CFIndex countedRead(CFReadStreamRef s,UInt8*b,CFIndex n){callsRead++;CFIndex r=rawRead(s,b,n);errno=EAGAIN;return r;}
static const UInt8 *countedBuffer(CFReadStreamRef s,CFIndex n,CFIndex*c){callsBuffer++;const UInt8*r=rawBuffer(s,n,c);errno=EAGAIN;return r;}
int dh_thunk_install_adapter(uint64_t address,void *replacement,void **original,const char *owner,const char *signature,char *error,size_t size){
    installs++;if(error&&size)error[0]=0;
    if(!address||!replacement||!original||!owner||!*owner||!signature||!*signature)return -2;
    if(failInstall){if(error&&size)snprintf(error,size,"owned host seam denied activation");return -4;}
    // This is only a deterministic publication/forwarding seam, NOT Dobby.
    if((void*)(uintptr_t)address==(void*)rawRead){__atomic_store_n(original,(void*)countedRead,__ATOMIC_RELEASE);registeredRead=replacement;return 0;}
    if((void*)(uintptr_t)address==(void*)rawBuffer){__atomic_store_n(original,(void*)countedBuffer,__ATOMIC_RELEASE);registeredBuffer=replacement;return 1;}
    return -2;
}
static const UInt8 owned[]="IDH_OWNED_PUBLIC_CF_ROUTING";
static int one(BOOL buffer){
    CFReadStreamRef stream=CFReadStreamCreateWithBytesNoCopy(kCFAllocatorDefault,owned,sizeof(owned)-1,kCFAllocatorNull);
    DHNetSnap *snap=[DHNetSnap new];dh_net_track_body_stream(snap,(__bridge NSInputStream*)stream,@"original-owned-public-CF",NO);
    CFReadStreamOpen(stream);UInt8 bytes[128]={0};CFIndex n=-1;
    if(buffer){const UInt8 *p=registeredBuffer?((const UInt8*(*)(CFReadStreamRef,CFIndex,CFIndex*))registeredBuffer)(stream,sizeof(owned)-1,&n):rawBuffer(stream,sizeof(owned)-1,&n);if(p&&n>0&&n<=sizeof(bytes))memcpy(bytes,p,(size_t)n);}
    else n=registeredRead?((CFIndex(*)(CFReadStreamRef,UInt8*,CFIndex))registeredRead)(stream,bytes,sizeof(bytes)):rawRead(stream,bytes,sizeof(bytes));
    int saved=errno;NSData *prefix=nil;NSDictionary *result=snapshot(snap,&prefix),*attempt=[result[@"attempts"]lastObject];
    BOOL original=n==sizeof(owned)-1&&!memcmp(bytes,owned,sizeof(owned)-1);
    BOOL captured=[prefix isEqual:[NSData dataWithBytes:owned length:sizeof(owned)-1]]&&[attempt[@"observedBytes"]unsignedLongLongValue]==sizeof(owned)-1;
    BOOL entry=[result[buffer?@"cfGetBufferEntryInline":@"cfReadEntryInline"]boolValue];
    printf("TYPED_ENTRY_SEAM API=%s original=%s returned=%ld observed=%llu captured=%lu errno=%d entryInline=%s\n",buffer?"CFReadStreamGetBuffer":"CFReadStreamRead",original?"PASS":"FAIL",(long)n,[attempt[@"observedBytes"]unsignedLongLongValue],(unsigned long)prefix.length,saved,entry?"true":"false");
    BOOL pass=original&&(failInstall?(!captured&&!entry&&[result[buffer?@"cfGetBufferEntryError":@"cfReadEntryError"]length]>0):(captured&&entry&&saved==EAGAIN));
    CFReadStreamClose(stream);CFRelease(stream);return pass?0:1;
}
int main(int argc,const char **argv){@autoreleasepool{
    failInstall=argc==2&&!strcmp(argv[1],"failure");events=[NSMutableArray new];dh_capture_init();
    rawRead=dlsym(RTLD_DEFAULT,"CFReadStreamRead");rawBuffer=dlsym(RTLD_DEFAULT,"CFReadStreamGetBuffer");if(!rawRead||!rawBuffer)return 69;
    install_body_stream_hooks();int errors=one(NO)+one(YES);
#ifdef DH_NET_STREAM_PUBLIC_ENTRY_ADAPTERS
    install_body_stream_hooks();if(installs!=2)errors++;
    if(!failInstall&&(callsRead!=1||callsBuffer!=1))errors++;
    if(!failInstall&&(orig_dh_CFReadStreamRead||orig_dh_CFReadStreamGetBuffer))errors++;
#endif
    printf("TYPED_ENTRY_SEAM_RESULT %s installs=%u readOriginalCalls=%u bufferOriginalCalls=%u boundary=host-seam-not-Dobby-or-iOS\n",errors?"FAIL":"PASS",installs,callsRead,callsBuffer);return errors?1:0;
}}
