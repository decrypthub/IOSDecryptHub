// Registration mode observes real installer tables. Mach-O mode delegates
// unchanged tables to production fishhook. Never assigns any orig_* slot.
#import <Foundation/Foundation.h>
#include <assert.h>
#include <errno.h>
#include <unistd.h>
#include <sys/stat.h>
#include "../src/hooks/behavior/hook_file.m"
#undef DH_BOARD
#include "../src/hooks/behavior/hook_network.m"
#define IDH_V23_NO_AUTOINSTALL 1
#include "v23_owned_fixture.m"

static BOOL registrationOnly;
static NSMutableDictionary<NSString *,NSMutableSet *> *owners;
static NSMutableArray<DHLogEntry *> *events;
static BOOL throwNext;
__thread int dh_in_hook;
int shared_io_real_rebind_symbols(struct rebinding r[],size_t n);
int rebind_symbols(struct rebinding r[],size_t n) {
    for(size_t i=0;i<n;i++) {
        NSString *name=@(r[i].name);
        if(!owners[name])owners[name]=[NSMutableSet new];
        [owners[name] addObject:[NSString stringWithFormat:@"%p",r[i].replacement]];
    }
    return registrationOnly?0:shared_io_real_rebind_symbols(r,n);
}
@implementation DHLogEntry
@end
@implementation DHLogStore
+ (instancetype)shared {static DHLogStore *s;static dispatch_once_t once;dispatch_once(&once,^{s=[DHLogStore new];});return s;}
- (void)append:(DHLogEntry *)e {if(throwNext){throwNext=NO;[NSException raise:@"SharedObserverFixture" format:@"owned expected observer failure"];}@synchronized(events){[events addObject:e];}}
- (void)replaceNetworkEntry:(DHLogEntry *)old with:(DHLogEntry *)next {@synchronized(events){NSUInteger i=[events indexOfObjectIdenticalTo:old];if(i==NSNotFound)[events addObject:next];else events[i]=next;}}
@end
NSString *DHCallStackFiltered(void){return @"shared-owner-test-sink";}
NSString *DHTimestampNow(void){return @"shared-owner-test-sink";}
BOOL dh_spoof_jb_should_hide_path(const char *p){(void)p;return NO;}
void dh_health_hook_fail(int b,const char *s){if(!registrationOnly)fprintf(stderr,"hook_fail %d %s\n",b,s);}
void dh_diag_append(int b,const char *l,const char *m){(void)b;(void)l;(void)m;}

@interface SharedIOProtocol : NSURLProtocol
@end
@implementation SharedIOProtocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)r{return [r.URL.host isEqual:@"shared-owner.fixture"];}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)r{return r;}
- (void)startLoading {NSHTTPURLResponse *r=[[NSHTTPURLResponse alloc]initWithURL:self.request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{}];[self.client URLProtocol:self didReceiveResponse:r cacheStoragePolicy:NSURLCacheStorageNotAllowed];[self.client URLProtocol:self didLoadData:[@"owned-response" dataUsingEncoding:NSUTF8StringEncoding]];[self.client URLProtocolDidFinishLoading:self];}
- (void)stopLoading {}
@end

static BOOL single_owner(void) {
    BOOL ok=YES;
    for(NSString *name in @[@"read",@"write",@"close"]){NSUInteger n=owners[name].count;printf("OWNER %s unique=%lu\n",name.UTF8String,(unsigned long)n);ok&=n==1;}
    return ok;
}
static NSDictionary *sample(NSString *phase,BOOL socketOn,BOOL fileOn,NSString *directory,NSURLSession *session,unsigned index) {
    dh_capture_set_operation(DH_OP_NETWORK_SOCKET,socketOn);dh_capture_set_operation(DH_OP_NETWORK_SEND,socketOn);dh_capture_set_operation(DH_OP_NETWORK_RECEIVE,socketOn);
    dh_capture_set_sub(DH_CAP_FILE_OPEN,fileOn);dh_capture_set_sub(DH_CAP_FILE_WRITE,fileOn);dh_capture_set_sub(DH_CAP_FILE_READ,fileOn);
    @synchronized(events){[events removeAllObjects];}
    NSDictionary *receipt=IDHV23RunOwnedFixture(session,[NSURL URLWithString:@"http://shared-owner.fixture/"],directory);
    NSMutableArray *rows=[NSMutableArray new];unsigned opened=0,written=0,readBack=0,cross=0;BOOL http=NO;NSMutableSet *directions=[NSMutableSet new];
    @synchronized(events){for(DHLogEntry *e in events){
        NSString *text=e.input?[[NSString alloc]initWithData:e.input encoding:NSUTF8StringEncoding]:@"";
        [rows addObject:@{@"category":@(e.category),@"algorithm":e.algorithm?:@"",@"operation":e.operation?:@"",@"detail":e.detail?:@"",@"inputUtf8":text?:@""}];
        if(e.category==DHCategoryFile&&[e.detail isEqual:receipt[@"file"]]){opened+=[e.algorithm isEqual:@"open"];written+=[e.algorithm isEqual:@"write"];readBack+=[e.algorithm isEqual:@"read"]&&[text isEqual:receipt[@"filePayload"]];}
        if(e.category==DHCategoryNetwork&&[e.algorithm isEqual:@"HTTP"]&&[text isEqual:receipt[@"httpPayload"]]&&[e.detail containsString:receipt[@"token"]])http=YES;
        if([e.algorithm isEqual:@"SOCKET"]&&[receipt[@"socketPayloads"] containsObject:text])[directions addObject:[e.operation stringByAppendingString:text]];
        if(([e.algorithm isEqual:@"SOCKET"]&&[text isEqual:receipt[@"filePayload"]])||(e.category==DHCategoryFile&&[receipt[@"socketPayloads"] containsObject:text]))cross++;
    }}
    NSDictionary *result=@{@"phase":phase,@"sample":@(index),@"receipt":receipt,@"events":rows,@"fileOpen":@(opened),@"fileWrite":@(written),@"fileRead":@(readBack),@"socketDirections":@(directions.count),@"http":@(http),@"crossClass":@(cross)};
    NSData *json=[NSJSONSerialization dataWithJSONObject:result options:NSJSONWritingPrettyPrinted error:NULL];
    NSString *path=[directory stringByAppendingPathComponent:[NSString stringWithFormat:@"%@-%u.json",phase,index]];
    assert([json writeToFile:path options:NSDataWritingWithoutOverwriting error:NULL]);
    assert([receipt[@"ioOK"] boolValue]&&[receipt[@"httpCompleted"] boolValue]&&[receipt[@"http"][@"status"] intValue]==200);
    dispatch_semaphore_wait(gFdLock,DISPATCH_TIME_FOREVER);
    BOOL ownedMappingRetired=![[gFdPath allValues] containsObject:receipt[@"file"]];
    dispatch_semaphore_signal(gFdLock);
    assert(ownedMappingRetired); // even FILE_OFF/BOTH_OFF keep close cleanup
    if(![receipt[@"reuseOK"] boolValue]){printf("PRECONDITION %s sample=%u no natural fd reuse; raw sample kept\n",phase.UTF8String,index);return result;}
    assert(opened==(fileOn?1u:0u)&&written==(fileOn?1u:0u)&&readBack==(fileOn?1u:0u));
    assert(directions.count==(socketOn?4u:0u)&&http&&!cross);
    printf("%s file=%u/%u/%u UDP=%lu HTTP=1 cross=0 realImports=1\n",phase.UTF8String,opened,written,readBack,(unsigned long)directions.count);
    return result;
}
static void phase(NSString *name,BOOL socketOn,BOOL fileOn,NSString *directory,NSURLSession *session) {
    for(unsigned i=1;i<=5;i++){NSDictionary *r=sample(name,socketOn,fileOn,directory,session,i);if([r[@"receipt"][@"reuseOK"] boolValue])return;}
    fprintf(stderr,"PRECONDITION natural fd reuse not observed for %s\n",name.UTF8String);exit(77);
}
#if SHARED_IO_OWNER_ADDITIONAL_TESTS
static void pair(int fds[2]) {
    fds[0]=socket(AF_INET,SOCK_DGRAM,0);fds[1]=socket(AF_INET,SOCK_DGRAM,0);assert(fds[0]>=0&&fds[1]>=0);
    struct sockaddr_in a,b;assert(v23_udp_address(fds[0],&a)&&v23_udp_address(fds[1],&b));
    assert(connect(fds[0],(struct sockaddr *)&b,sizeof(b))==0&&connect(fds[1],(struct sockaddr *)&a,sizeof(a))==0);
}
static void extra_checks(NSString *directory) {
    NSString *path=[directory stringByAppendingPathComponent:@"original-call-side-effects.bin"];
    int fd=open(path.fileSystemRepresentation,O_CREAT|O_EXCL|O_RDWR,0600);assert(fd>=0);
    // Seed contradictory cached socket state. The shared owner must still route
    // this real regular fd as a file by SO_TYPE, not manufacture a socket event.
    dh_net_set_fd_state(fd,DH_NET_FD_SOCKET);
    @synchronized(events){[events removeAllObjects];}
    errno=EDOM;assert(write(fd,"ORIGINAL_CALL_ONCE",18)==18&&errno==EDOM);
    struct stat st;assert(fstat(fd,&st)==0&&st.st_size==18&&lseek(fd,0,SEEK_CUR)==18);
    assert(lseek(fd,0,SEEK_SET)==0);char b[32]={0};errno=ERANGE;
    assert(read(fd,b,5)==5&&errno==ERANGE&&!memcmp(b,"ORIGI",5)&&lseek(fd,0,SEEK_CUR)==5);
    unsigned fileWrite=0,fileRead=0,socketForFile=0;
    @synchronized(events){for(DHLogEntry *e in events){if(e.category==DHCategoryFile&&[e.detail isEqual:path]){fileWrite+=[e.algorithm isEqual:@"write"];fileRead+=[e.algorithm isEqual:@"read"];}if([e.algorithm isEqual:@"SOCKET"])socketForFile++;}}
    assert(fileWrite==1&&fileRead==1&&!socketForFile);
    assert(lseek(fd,0,SEEK_SET)==0);throwNext=YES;errno=E2BIG;
    assert(write(fd,"ONCE",4)==4&&errno==E2BIG&&lseek(fd,0,SEEK_CUR)==4&&!dh_in_hook);
    errno=EDOM;assert(close(fd)==0&&errno==EDOM);
    assert(!dh_net_is_external_socket_fd(fd)&&!gFdPath[@(fd)]);
    puts("REAL_ORIGINAL side effects write-size/offset=18 read-offset=5 observer-throw-write-offset=4 errno preserved actual-fd-type=file");
    int fds[2];pair(fds);const char text[]="SHARED_NATIVE_SEND_RECV";ssize_t n=sizeof(text)-1;
    @synchronized(events){[events removeAllObjects];}
    assert(send(fds[0],text,n,0)==n);assert(recv(fds[1],b,sizeof(b),0)==n&&!memcmp(b,text,n));
    assert(close(fds[0])==0&&close(fds[1])==0);
    // Darwin may reject sendto with an explicit destination on a connected UDP
    // socket. Use genuinely unconnected owned sockets for sendto/sendmsg.
    fds[0]=socket(AF_INET,SOCK_DGRAM,0);fds[1]=socket(AF_INET,SOCK_DGRAM,0);assert(fds[0]>=0&&fds[1]>=0);
    struct sockaddr_in sender,dest;assert(v23_udp_address(fds[0],&sender)&&v23_udp_address(fds[1],&dest));
    assert(sendto(fds[0],text,n,0,(struct sockaddr *)&dest,sizeof(dest))==n);
    assert(recvfrom(fds[1],b,sizeof(b),0,NULL,NULL)==n&&!memcmp(b,text,n));
    struct iovec iov[2]={{(void *)"SHARED_NATIVE_",14},{(void *)"SEND_RECV",9}};struct msghdr msg={0};msg.msg_iov=iov;msg.msg_iovlen=2;msg.msg_name=&dest;msg.msg_namelen=sizeof(dest);
    assert(sendmsg(fds[0],&msg,0)==23);struct iovec output={b,sizeof(b)};struct msghdr reply={0};reply.msg_iov=&output;reply.msg_iovlen=1;
    assert(recvmsg(fds[1],&reply,0)==23&&!memcmp(b,"SHARED_NATIVE_SEND_RECV",23));
    unsigned sent=0,received=0;@synchronized(events){for(DHLogEntry *e in events){if([e.algorithm isEqual:@"SOCKET"]){sent+=[e.operation isEqual:@"send"];received+=[e.operation isEqual:@"recv"];}}}assert(sent==3&&received==3);
    assert(close(fds[0])==0&&close(fds[1])==0);pair(fds);
    dh_net_mark_internal_fd(fds[0]);dh_net_mark_internal_fd(fds[1]);@synchronized(events){[events removeAllObjects];}
    assert(write(fds[0],text,n)==n);assert(read(fds[1],b,sizeof(b))==n&&!memcmp(b,text,n));
    @synchronized(events){for(DHLogEntry *e in events)assert(![e.algorithm isEqual:@"SOCKET"]);}
    // Controlled metadata interleaving: an old close token must not retire a
    // newer registration at this same still-owned fd. No dup2 or foreign fd.
    uint64_t old=dh_net_shared_close_token(fds[0]);dh_net_set_fd_state(fds[0],DH_NET_FD_SOCKET);
    dh_net_observe_shared_close(fds[0],old,0);assert(dh_net_is_external_socket_fd(fds[0]));
    uint64_t current=dh_net_shared_close_token(fds[0]);dh_net_observe_shared_close(fds[0],current,-1);assert(dh_net_is_external_socket_fd(fds[0]));
    assert(close(fds[0])==0&&close(fds[1])==0);assert(!dh_net_is_external_socket_fd(fds[0])&&!dh_net_is_internal_fd(fds[1]));
    puts("NATIVE_NETWORK send/recv+sendto/recvfrom+sendmsg/recvmsg exact, internal I/O suppressed, old-close-token/new-registration and failed-close metadata preserved");
}
#endif
int main(int argc,char **argv){@autoreleasepool{
    assert(argc==3);registrationOnly=!strcmp(argv[1],"registration");owners=[NSMutableDictionary new];events=[NSMutableArray new];dh_capture_init();
    if(registrationOnly){
        dh_install_file_hooks();install_socket_hooks();dh_install_file_hooks();install_socket_hooks();
        BOOL ok=single_owner();puts("SCOPE registration tables only; no syscall or Mach-O runtime claim");return ok?0:1;
    }
    NSString *directory=@(argv[2]);assert([NSFileManager.defaultManager createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:NULL]);
    (void)DHTimestampNow();(void)DHCallStackFiltered();(void)NSProcessInfo.processInfo;[NSData data];
    dh_install_file_hooks();dh_install_network_hooks();assert(single_owner());
    NSURLSessionConfiguration *configuration=NSURLSessionConfiguration.ephemeralSessionConfiguration;configuration.protocolClasses=@[SharedIOProtocol.class];NSURLSession *session=[NSURLSession sessionWithConfiguration:configuration];
    phase(@"BASELINE",YES,YES,directory,session);phase(@"SOCKET_OFF",NO,YES,directory,session);phase(@"RESTORED",YES,YES,directory,session);
    phase(@"FILE_OFF",YES,NO,directory,session);phase(@"BOTH_OFF",NO,NO,directory,session);phase(@"REAPPLIED",YES,YES,directory,session);
#if SHARED_IO_OWNER_ADDITIONAL_TESTS
    extra_checks(directory);
#endif
    char byte=0;errno=EDOM;assert(read(-1,&byte,1)==-1&&errno==EBADF);errno=EDOM;assert(write(-1,&byte,1)==-1&&errno==EBADF);errno=EDOM;assert(close(-1)==-1&&errno==EBADF);
    [session finishTasksAndInvalidate];puts("PASS actual production Mach-O fishhook installation, unique shared owner, real file/UDP/NSURLSession, toggle/close/reuse/error paths; fixture sink/spoof/HTTP protocol, NOT iOS physical acceptance");
}return 0;}
