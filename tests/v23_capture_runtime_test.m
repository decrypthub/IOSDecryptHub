// Real typed production wrapper chain; NOT fishhook import-slot or iOS acceptance.
#import <Foundation/Foundation.h>
#include <assert.h>
#include "../src/hooks/behavior/hook_file.m"
#undef DH_BOARD
#include "../src/hooks/behavior/hook_network.m"
#define IDH_V23_NO_AUTOINSTALL 1
#define IDHV23_OPEN hooked_open
#define IDHV23_WRITE hooked_write
#define IDHV23_READ hooked_read
#define IDHV23_CLOSE hooked_close
#define IDHV23_SOCKET hooked_dh_socket
#define IDHV23_CONNECT hooked_dh_connect
#include "v23_owned_fixture.m"

static NSMutableArray<DHLogEntry *> *v23_events;
__thread int dh_in_hook;
@implementation DHLogEntry
@end
@implementation DHLogStore
+ (instancetype)shared {static DHLogStore *s;static dispatch_once_t once;dispatch_once(&once,^{s=[DHLogStore new];});return s;}
- (void)append:(DHLogEntry *)e {@synchronized(v23_events){[v23_events addObject:e];}}
- (void)replaceNetworkEntry:(DHLogEntry *)old with:(DHLogEntry *)next {@synchronized(v23_events){NSUInteger i=[v23_events indexOfObjectIdenticalTo:old];if(i==NSNotFound)[v23_events addObject:next];else v23_events[i]=next;}}
@end
NSString *DHCallStackFiltered(void){return @"owned-runtime-fixture";}
NSString *DHTimestampNow(void){return @"owned-runtime-fixture";}
BOOL dh_spoof_jb_should_hide_path(const char *path){(void)path;return NO;}
int rebind_symbols(struct rebinding r[],size_t n){(void)r;(void)n;return 0;}
void dh_dlsym_register_rebindings(const struct rebinding *r,size_t n){(void)r;(void)n;}
void dh_health_hook_fail(int b,const char *s){fprintf(stderr,"hook_fail %d %s\n",b,s);}
void dh_diag_append(int b,const char *l,const char *m){(void)b;(void)l;(void)m;}

@interface IDHV23Protocol : NSURLProtocol
@end
@implementation IDHV23Protocol
+ (BOOL)canInitWithRequest:(NSURLRequest *)request {return [request.URL.host isEqualToString:@"idh-v23.fixture"];}
+ (NSURLRequest *)canonicalRequestForRequest:(NSURLRequest *)request {return request;}
- (void)startLoading {NSHTTPURLResponse *response=[[NSHTTPURLResponse alloc] initWithURL:self.request.URL statusCode:200 HTTPVersion:@"HTTP/1.1" headerFields:@{}];[self.client URLProtocol:self didReceiveResponse:response cacheStoragePolicy:NSURLCacheStorageNotAllowed];[self.client URLProtocol:self didLoadData:[@"IDH_V23_HTTP_RESPONSE\n" dataUsingEncoding:NSUTF8StringEncoding]];[self.client URLProtocolDidFinishLoading:self];}
- (void)stopLoading {}
@end

static void v23_bind_chain(void) {
    orig_open=open;orig_write=write;orig_read=read;orig_close=close;
    orig_pread=pread;orig_mmap=mmap;orig_unlink=unlink;orig_rename=rename;
    orig_dh_socket=socket;orig_dh_connect=connect;
    install_urlsession_hook();
}
static void v23_save_sample(NSString *name, unsigned sample, NSDictionary *receipt, NSString *directory) {
    NSMutableArray *rows=[NSMutableArray new];
    @synchronized(v23_events){for(DHLogEntry *e in v23_events){
        NSString *input=e.input?[[NSString alloc] initWithData:e.input encoding:NSUTF8StringEncoding]:@"";
        [rows addObject:@{@"category":@(e.category),@"algorithm":e.algorithm?:@"",@"operation":e.operation?:@"",@"detail":e.detail?:@"",@"inputText":input?:@""}];
    }}
    NSData *data=[NSJSONSerialization dataWithJSONObject:@{@"receipt":receipt,@"events":rows} options:NSJSONWritingPrettyPrinted error:NULL];
    NSString *path=[directory stringByAppendingPathComponent:[NSString stringWithFormat:@"%@-sample-%u.json",name,sample]];
    assert([data writeToFile:path options:NSDataWritingWithoutOverwriting error:NULL]);
}
static NSDictionary *v23_phase(NSString *name, BOOL socketOn, NSString *directory, NSURLSession *session) {
    dh_capture_set_operation(DH_OP_NETWORK_SOCKET,socketOn);
    dh_capture_set_operation(DH_OP_NETWORK_SEND,socketOn);
    dh_capture_set_operation(DH_OP_NETWORK_RECEIVE,socketOn);
    NSDictionary *receipt=nil;
    for(unsigned sample=1;sample<=5;sample++) {
        @synchronized(v23_events){[v23_events removeAllObjects];}
        receipt=IDHV23RunOwnedFixture(session,[NSURL URLWithString:@"http://idh-v23.fixture/"],directory);
        // Preserve every real sample before any assertion or bounded retry.
        v23_save_sample(name,sample,receipt,directory);
        assert([receipt[@"ioOK"] boolValue]);
        assert([receipt[@"httpCompleted"] boolValue] && [receipt[@"http"][@"status"] intValue]==200);
        if([receipt[@"reuseOK"] boolValue])break;
        printf("PRECONDITION_NOT_MET %s sample=%u natural fd reuse absent; sample retained, no dup2\n",name.UTF8String,sample);
    }
    if(![receipt[@"reuseOK"] boolValue]) {
        fprintf(stderr,"PRECONDITION_NOT_MET %s: no natural owned-fd reuse in five retained samples\n",name.UTF8String);
        exit(77);
    }
    NSString *token=receipt[@"token"],*path=receipt[@"file"];
    NSMutableArray *rows=[NSMutableArray new];
    BOOL fileOpen=NO,fileWrite=NO,fileRead=NO,http=NO,socketAOut=NO,socketAIn=NO,socketBOut=NO,socketBIn=NO;
    unsigned crossClass=0, socketCount=0, fileOpenCount=0, fileWriteCount=0, fileReadCount=0;
    @synchronized(v23_events){for(DHLogEntry *e in v23_events){
        NSString *input=e.input?[[NSString alloc] initWithData:e.input encoding:NSUTF8StringEncoding]:@"";
        if(e.category==DHCategoryFile && [e.detail isEqualToString:path]) {
            fileOpenCount += [e.algorithm isEqualToString:@"open"];
            fileWriteCount += [e.algorithm isEqualToString:@"write"];
            fileReadCount += [e.algorithm isEqualToString:@"read"];
            fileOpen|=[e.algorithm isEqualToString:@"open"];fileWrite|=[e.algorithm isEqualToString:@"write"];fileRead|=[e.algorithm isEqualToString:@"read"] && [input isEqual:receipt[@"filePayload"]];
        }
        if(e.category==DHCategoryNetwork && [e.algorithm isEqualToString:@"HTTP"] && [e.detail containsString:token] && [input isEqual:receipt[@"httpPayload"]])http=YES;
        if([e.algorithm isEqualToString:@"SOCKET"] && [input containsString:token]){
            socketCount++;BOOL out=[e.operation isEqualToString:@"send"],in=[e.operation isEqualToString:@"recv"];
            socketAOut|=out&&[input containsString:@"IDH_V23_SOCKET_A_"];socketAIn|=in&&[input containsString:@"IDH_V23_SOCKET_A_"];
            socketBOut|=out&&[input containsString:@"IDH_V23_SOCKET_B_"];socketBIn|=in&&[input containsString:@"IDH_V23_SOCKET_B_"];
            if([input containsString:@"IDH_V23_FILE_"])crossClass++;
        }
        if(e.category==DHCategoryFile && [input containsString:@"IDH_V23_SOCKET_"])crossClass++;
        [rows addObject:@{@"category":@(e.category),@"algorithm":e.algorithm?:@"",@"operation":e.operation?:@"",@"detail":e.detail?:@"",@"inputText":input?:@""}];
    }}
    assert(fileOpen&&fileWrite&&fileRead&&http&&!crossClass);
    // Stale file metadata on a reused fd would log a second write without an
    // input blob. Counting exact owned-path events catches that failure too.
    assert(fileOpenCount==1 && fileWriteCount==1 && fileReadCount==1);
    assert(socketOn?(socketAOut&&socketAIn&&socketBOut&&socketBIn):(socketCount==0));
    NSDictionary *result=@{@"phase":name,@"receipt":receipt,@"socketEnabled":@(socketOn),@"events":rows,
        @"fileOpen":@(fileOpen),@"fileWrite":@(fileWrite),@"fileRead":@(fileRead),@"http":@(http),@"socketCount":@(socketCount),@"crossClass":@(crossClass)};
    NSData *json=[NSJSONSerialization dataWithJSONObject:result options:NSJSONWritingPrettyPrinted error:NULL];
    assert([json writeToFile:[directory stringByAppendingPathComponent:[name stringByAppendingString:@".json"]] atomically:YES]);
    printf("%s file=open/write/read HTTP=present socketPayloadEvents=%u fdReuse=exact crossClass=%u\n",name.UTF8String,socketCount,crossClass);
    return result;
}
int main(int argc,char **argv){@autoreleasepool{
    assert(argc==2);NSString *directory=@(argv[1]);
    assert([NSFileManager.defaultManager createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:NULL]);
    dh_capture_init();v23_events=[NSMutableArray new];v23_bind_chain();
    NSURLSessionConfiguration *configuration=NSURLSessionConfiguration.ephemeralSessionConfiguration;
    configuration.protocolClasses=@[IDHV23Protocol.class];NSURLSession *session=[NSURLSession sessionWithConfiguration:configuration];
    v23_phase(@"BASELINE",YES,directory,session);v23_phase(@"SOCKET_OFF",NO,directory,session);v23_phase(@"RESTORED",YES,directory,session);
    [session finishTasksAndInvalidate];
    puts("PASS real production file/socket typed wrapper chain plus actual NSURLSession/NSURLProtocol; sink, fishhook installation and spoof are fixture boundaries, NOT physical V23 PASS");
}return 0;}
