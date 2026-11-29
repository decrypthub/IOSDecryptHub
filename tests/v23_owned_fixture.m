// Link this file only into the owned CryptoTestHost fixture, never the Agent.
// Explicit trigger: dhtest://v23_fixture. It never changes IDH configuration.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

#ifndef IDHV23_OPEN
#define IDHV23_OPEN open
#define IDHV23_WRITE write
#define IDHV23_READ read
#define IDHV23_CLOSE close
#define IDHV23_SOCKET socket
#define IDHV23_CONNECT connect
#endif

static BOOL v23_udp_address(int fd, struct sockaddr_in *address) {
    memset(address, 0, sizeof(*address));
    address->sin_family = AF_INET;
    address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t length = sizeof(*address);
    struct timeval timeout = {.tv_sec = 2, .tv_usec = 0};
    return setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) == 0 &&
        bind(fd, (struct sockaddr *)address, sizeof(*address)) == 0 &&
        getsockname(fd, (struct sockaddr *)address, &length) == 0;
}

static NSDictionary *v23_transfer(int sender, int receiver, NSData *payload) {
    ssize_t written = IDHV23_WRITE(sender, payload.bytes, payload.length);
    int writeError = written < 0 ? errno : 0;
    char buffer[512] = {0};
    ssize_t received = written == (ssize_t)payload.length ?
        IDHV23_READ(receiver, buffer, sizeof(buffer)) : -1;
    int readError = received < 0 ? errno : 0;
    BOOL exact = received == (ssize_t)payload.length &&
        !memcmp(buffer, payload.bytes, payload.length);
    return @{@"written":@(written), @"received":@(received), @"exact":@(exact),
             @"writeErrno":@(writeError), @"readErrno":@(readError)};
}

// No mocks here: real POSIX file/socket I/O and real NSURLSession. Tests may
// explicitly route API calls through the real typed production wrappers.
NSDictionary *IDHV23RunOwnedFixture(NSURLSession *session, NSURL *httpURL,
                                    NSString *parentDirectory) {
    NSString *token = [NSUUID.UUID.UUIDString stringByReplacingOccurrencesOfString:@"-" withString:@""];
    NSString *directory = [parentDirectory stringByAppendingPathComponent:
        [@"idh_v23_" stringByAppendingString:token]];
    NSString *file = [directory stringByAppendingPathComponent:@"owned_probe.bin"];
    NSMutableDictionary *receipt = [@{@"schema":@1, @"token":token, @"pid":@(getpid()),
        @"bundleId":NSBundle.mainBundle.bundleIdentifier ?: @"host-runtime-fixture",
        @"file":file, @"usesRealAPIs":@YES, @"configurationChangedByFixture":@NO,
        @"ioOK":@NO, @"reuseOK":@NO, @"httpCompleted":@NO} mutableCopy];
    NSString *(*processGeneration)(void) = (NSString *(*)(void))dlsym(RTLD_DEFAULT, "DHProcessGeneration");
    receipt[@"processGeneration"] = processGeneration ? (processGeneration() ?: @"") : @"unavailable-host-runtime-fixture";
    NSError *directoryError = nil;
    BOOL created = [NSFileManager.defaultManager createDirectoryAtPath:directory
        withIntermediateDirectories:NO attributes:nil error:&directoryError];
    if (!created) {
        receipt[@"error"] = directoryError.localizedDescription ?: @"create owned directory failed";
        return receipt;
    }
    int a = IDHV23_SOCKET(AF_INET, SOCK_DGRAM, 0);
    int b = IDHV23_SOCKET(AF_INET, SOCK_DGRAM, 0);
    int fileFD = -1, secondSocket = -1;
    struct sockaddr_in aa, ba, secondAddress;
    BOOL connected = a >= 0 && b >= 0 && v23_udp_address(a, &aa) && v23_udp_address(b, &ba) &&
        IDHV23_CONNECT(a, (struct sockaddr *)&ba, sizeof(ba)) == 0 &&
        IDHV23_CONNECT(b, (struct sockaddr *)&aa, sizeof(aa)) == 0;
    receipt[@"socketFD"] = @(a);
    receipt[@"peerFD"] = @(b);
    NSData *socketA = [[NSString stringWithFormat:@"IDH_V23_SOCKET_A_%@\n", token]
        dataUsingEncoding:NSUTF8StringEncoding];
    NSData *socketB = [[NSString stringWithFormat:@"IDH_V23_SOCKET_B_%@\n", token]
        dataUsingEncoding:NSUTF8StringEncoding];
    NSData *fileData = [[NSString stringWithFormat:@"IDH_V23_FILE_%@\n", token]
        dataUsingEncoding:NSUTF8StringEncoding];
    if (connected) receipt[@"socketA"] = v23_transfer(a, b, socketA);
    int closedSocket = a;
    int closeSocketResult = a >= 0 ? IDHV23_CLOSE(a) : -1;
    a = -1;
    receipt[@"closedSocketResult"] = @(closeSocketResult);
    fileFD = IDHV23_OPEN(file.fileSystemRepresentation, O_CREAT | O_EXCL | O_RDWR, 0600);
    receipt[@"fileFD"] = @(fileFD);
    ssize_t written = fileFD >= 0 ? IDHV23_WRITE(fileFD, fileData.bytes, fileData.length) : -1;
    off_t seek = fileFD >= 0 ? lseek(fileFD, 0, SEEK_SET) : -1;
    char readBuffer[512] = {0};
    ssize_t received = seek == 0 ? IDHV23_READ(fileFD, readBuffer, sizeof(readBuffer)) : -1;
    BOOL fileExact = received == (ssize_t)fileData.length &&
        !memcmp(readBuffer, fileData.bytes, fileData.length);
    receipt[@"fileTransfer"] = @{@"written":@(written), @"received":@(received), @"exact":@(fileExact)};
    int closeFileResult = fileFD >= 0 ? IDHV23_CLOSE(fileFD) : -1;
    int closedFile = fileFD;
    fileFD = -1;
    receipt[@"closedFileResult"] = @(closeFileResult);
    secondSocket = IDHV23_SOCKET(AF_INET, SOCK_DGRAM, 0);
    receipt[@"reusedSocketFD"] = @(secondSocket);
    BOOL secondConnected = b >= 0 && secondSocket >= 0 &&
        v23_udp_address(secondSocket, &secondAddress) &&
        IDHV23_CONNECT(secondSocket, (struct sockaddr *)&ba, sizeof(ba)) == 0 &&
        IDHV23_CONNECT(b, (struct sockaddr *)&secondAddress, sizeof(secondAddress)) == 0;
    if (secondConnected) receipt[@"socketB"] = v23_transfer(secondSocket, b, socketB);
    if (secondSocket >= 0) receipt[@"closedSecondSocketResult"] = @(IDHV23_CLOSE(secondSocket));
    if (b >= 0) receipt[@"closedPeerResult"] = @(IDHV23_CLOSE(b));
    receipt[@"reuseOK"] = @(closedSocket >= 0 && closedSocket == closedFile && closedFile == secondSocket &&
        closeSocketResult == 0 && closeFileResult == 0);
    receipt[@"ioOK"] = @(connected && secondConnected && [receipt[@"socketA"][@"exact"] boolValue] &&
        [receipt[@"socketB"][@"exact"] boolValue] && fileExact && written == (ssize_t)fileData.length);
    receipt[@"filePayload"] = [[NSString alloc] initWithData:fileData encoding:NSUTF8StringEncoding];
    receipt[@"socketPayloads"] = @[[[NSString alloc] initWithData:socketA encoding:NSUTF8StringEncoding],
                                   [[NSString alloc] initWithData:socketB encoding:NSUTF8StringEncoding]];
    if (session && httpURL) {
        NSURLComponents *components = [NSURLComponents componentsWithURL:httpURL resolvingAgainstBaseURL:NO];
        components.queryItems = @[[NSURLQueryItem queryItemWithName:@"idh_v23" value:token]];
        NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:components.URL];
        request.HTTPMethod = @"POST";
        request.timeoutInterval = 3;
        request.HTTPBody = [[NSString stringWithFormat:@"IDH_V23_HTTP_%@\n", token]
            dataUsingEncoding:NSUTF8StringEncoding];
        [request setValue:token forHTTPHeaderField:@"X-IDH-V23"];
        dispatch_semaphore_t done = dispatch_semaphore_create(0);
        __block BOOL completed = NO;
        __block NSDictionary *httpResult;
        NSURLSessionDataTask *task = [session dataTaskWithRequest:request completionHandler:
            ^(NSData *data, NSURLResponse *response, NSError *error) {
                httpResult = @{@"error":error.localizedDescription ?: @"", @"responseBytes":@(data.length),
                    @"status":[response isKindOfClass:NSHTTPURLResponse.class] ? @(((NSHTTPURLResponse *)response).statusCode) : @0};
                completed = YES;
                dispatch_semaphore_signal(done);
            }];
        [task resume];
        long waited = dispatch_semaphore_wait(done, dispatch_time(DISPATCH_TIME_NOW, 4 * NSEC_PER_SEC));
        if (waited != 0) [task cancel];
        receipt[@"httpCompleted"] = @(waited == 0 && completed);
        if (waited == 0 && httpResult) receipt[@"http"] = httpResult;
        receipt[@"httpURL"] = request.URL.absoluteString;
        receipt[@"httpPayload"] = [[NSString alloc] initWithData:request.HTTPBody encoding:NSUTF8StringEncoding];
    }
    NSString *receiptPath = [directory stringByAppendingPathComponent:@"RECEIPT.json"];
    receipt[@"receiptPath"] = receiptPath;
    NSData *json = [NSJSONSerialization dataWithJSONObject:receipt options:NSJSONWritingPrettyPrinted error:NULL];
    BOOL saved = [json writeToFile:receiptPath options:NSDataWritingWithoutOverwriting error:NULL];
    fprintf(stdout, "IDH_V23_RECEIPT %s saved=%d\n", receiptPath.fileSystemRepresentation, saved);
    fflush(stdout);
    return receipt;
}

#ifndef IDH_V23_NO_AUTOINSTALL
static BOOL (*v23_original_trigger)(id, SEL, NSString *);
static NSDictionary *v23_last_receipt;
static BOOL v23_running;
// ARC strong statics deliberately own these controlled inputs until process
// exit. No leaked +1 object, temporary autorelease receiver, or user object.
@interface IDHV23OwnedProbe : NSObject {
@public
    int _v23Count;
    __strong NSString *_v23Label;
    __strong NSData *_v23Data;
}
@end
@implementation IDHV23OwnedProbe
@end
static IDHV23OwnedProbe *v23_owned_probe;
static NSData *v23_owned_data;
static const char v23_owned_data_bytes[] = "IDH_V23_OWNED_DATA_20261128\n";
static BOOL v23_trigger(id receiver, SEL selector, NSString *key) {
    if (![key isEqualToString:@"v23_fixture"])
        return v23_original_trigger ? v23_original_trigger(receiver, selector, key) : NO;
    @synchronized(NSClassFromString(@"IDHV23OwnedFixture")) {
        if(v23_running) { NSLog(@"IDH_V23_REFUSED fixture already running"); return YES; }
        v23_running=YES;
        v23_last_receipt=nil;
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        NSString *(*httpURL)(void) = (NSString *(*)(void))dlsym(RTLD_DEFAULT, "dh_http_url");
        NSString *urlString = httpURL ? httpURL() : nil;
        NSURL *url = [NSURL URLWithString:urlString ?: @""];
        if (!url || ![@[@"127.0.0.1", @"localhost"] containsObject:url.host]) {
            NSLog(@"IDH_V23_REFUSED missing current loopback Agent URL");
            @synchronized(NSClassFromString(@"IDHV23OwnedFixture")) {
                v23_last_receipt=@{@"error":@"missing current loopback Agent URL"};v23_running=NO;
            }
            return;
        }
        NSDictionary *receipt=IDHV23RunOwnedFixture(NSURLSession.sharedSession, url, NSTemporaryDirectory());
        @synchronized(NSClassFromString(@"IDHV23OwnedFixture")) {v23_last_receipt=receipt;v23_running=NO;}
    });
    return YES;
}
@interface IDHV23OwnedFixture : NSObject
+ (NSString *)fixtureVersion;
+ (BOOL)isRunning;
+ (NSString *)lastReceiptPath;
+ (NSString *)lastReceiptJSON;
+ (NSString *)initializeOwnedInputs;
+ (NSString *)ownedInputsJSON;
@end
@implementation IDHV23OwnedFixture
+ (NSString *)fixtureVersion {return @"v23-owned-2";}
+ (BOOL)isRunning {@synchronized(self){return v23_running;}}
+ (NSString *)lastReceiptPath {@synchronized(self){return v23_last_receipt[@"receiptPath"] ?: @"";}}
+ (NSString *)lastReceiptJSON {@synchronized(self){
    NSData *data=[NSJSONSerialization dataWithJSONObject:v23_last_receipt ?: @{} options:0 error:NULL];
    return [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"{}";
}}
+ (NSString *)initializeOwnedInputs {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        @synchronized(self) {
            v23_owned_probe=[IDHV23OwnedProbe new];
            v23_owned_probe->_v23Count=230028;
            v23_owned_probe->_v23Label=@"IDH_V23_OWNED_OBJECT_20261128";
            v23_owned_data=[NSData dataWithBytes:v23_owned_data_bytes length:sizeof(v23_owned_data_bytes)-1];
            v23_owned_probe->_v23Data=v23_owned_data;
        }
    });
    return [self ownedInputsJSON];
}
+ (NSString *)ownedInputsJSON {@synchronized(self){
    NSString *(*generation)(void)=(NSString *(*)(void))dlsym(RTLD_DEFAULT,"DHProcessGeneration");
    NSMutableDictionary *receipt=[@{@"schema":@1,@"fixtureVersion":[self fixtureVersion],
        @"pid":@(getpid()),@"processGeneration":generation?(generation()?:@""):@"unavailable-host-runtime-fixture",
        @"initialized":@(v23_owned_probe!=nil && v23_owned_data!=nil),
        @"ownership":@"ARC strong static until this owned Demo process exits"} mutableCopy];
    if(v23_owned_probe && v23_owned_data) {
        NSMutableString *hex=[NSMutableString stringWithCapacity:v23_owned_data.length*2];
        const unsigned char *bytes=v23_owned_data.bytes;
        for(NSUInteger i=0;i<v23_owned_data.length;i++)[hex appendFormat:@"%02x",bytes[i]];
        receipt[@"object"]=@{@"address":[NSString stringWithFormat:@"%p",(__bridge void *)v23_owned_probe],
            @"class":NSStringFromClass(v23_owned_probe.class),
            @"dataIvar":@"_v23Data",
            @"expectedIvars":@{@"_v23Count":@230028,@"_v23Label":@"IDH_V23_OWNED_OBJECT_20261128"},
            @"actualIvars":@{@"_v23Count":@(v23_owned_probe->_v23Count),@"_v23Label":v23_owned_probe->_v23Label}};
        receipt[@"data"]=@{@"address":[NSString stringWithFormat:@"%p",(__bridge void *)v23_owned_data],
            @"class":NSStringFromClass(v23_owned_data.class),@"length":@(v23_owned_data.length),
            @"hex":hex,@"utf8":[[NSString alloc] initWithData:v23_owned_data encoding:NSUTF8StringEncoding]};
    }
    NSData *json=[NSJSONSerialization dataWithJSONObject:receipt options:0 error:NULL];
    return [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] ?: @"{}";
}}
+ (void)load {
    @autoreleasepool {
        if (![NSBundle.mainBundle.bundleIdentifier isEqualToString:@"com.taisuii.cryptotesthost"]) return;
        Method method = class_getInstanceMethod(NSClassFromString(@"TestVC"), NSSelectorFromString(@"triggerByKey:"));
        if (!method) { NSLog(@"IDH_V23_REFUSED owned TestVC trigger missing"); return; }
        v23_original_trigger = (BOOL (*)(id, SEL, NSString *))method_setImplementation(method, (IMP)v23_trigger);
    }
}
@end
#endif
