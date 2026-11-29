#import "network_owned_fixture.h"
#import <CommonCrypto/CommonDigest.h>

static NSString *dh_n_sha(NSData *data) {
    unsigned char digest[CC_SHA256_DIGEST_LENGTH]; CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *s = [NSMutableString new]; for (unsigned i=0;i<sizeof(digest);i++) [s appendFormat:@"%02x",digest[i]]; return s;
}
static NSDictionary *dh_n_error(NSError *error) { return @{@"domain":error.domain?:@"",@"code":@(error.code),@"description":error.localizedDescription?:@""}; }
static BOOL dh_n_wait(dispatch_semaphore_t semaphore) { return dispatch_semaphore_wait(semaphore,dispatch_time(DISPATCH_TIME_NOW,12*NSEC_PER_SEC))==0; }
static BOOL dh_n_echo_ok(NSDictionary *row) { return [row[@"completed"]boolValue]&&[row[@"callback"]boolValue]&&[row[@"status"]intValue]==200&&[row[@"error"][@"code"]intValue]==0&&[row[@"echo"][@"bodyLen"]unsignedLongLongValue]==[row[@"expectedLength"]unsignedLongLongValue]&&[row[@"echo"][@"bodySHA256"]isEqual:row[@"expectedSHA256"]]&&[row[@"originalHTTPBodyNil"]boolValue]; }
static NSURL *dh_n_url(NSURL *base, NSString *path, NSString *token) { return [NSURL URLWithString:[NSString stringWithFormat:@"%@?token=%@",path,token] relativeToURL:base].absoluteURL; }
static NSDictionary *dh_n_post(NSURLSession *session, NSURL *url, NSInputStream *stream, NSData *expected, BOOL cancel) {
    NSMutableURLRequest *request=[NSMutableURLRequest requestWithURL:url];request.HTTPMethod=@"POST";request.timeoutInterval=6;
    [request setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];request.HTTPBodyStream=stream;
    BOOL bodyIsNil=request.HTTPBody==nil; dispatch_semaphore_t done=dispatch_semaphore_create(0);
    NSMutableDictionary *receipt=[NSMutableDictionary new];
    NSURLSessionDataTask *task=[session dataTaskWithRequest:request completionHandler:^(NSData *data,NSURLResponse *response,NSError *error){
        id echo=data.length?[NSJSONSerialization JSONObjectWithData:data options:0 error:NULL]:nil;
        @synchronized(receipt){receipt[@"callback"]=@YES;receipt[@"status"]=@([response isKindOfClass:NSHTTPURLResponse.class]?[(NSHTTPURLResponse *)response statusCode]:0);receipt[@"error"]=dh_n_error(error);receipt[@"echo"]=[echo isKindOfClass:NSDictionary.class]?echo:@{};}
        dispatch_semaphore_signal(done);
    }];
    [task resume];if(cancel)[task cancel];BOOL completed=dh_n_wait(done);if(!completed)[task cancel];
    @synchronized(receipt){receipt[@"completed"]=@(completed);receipt[@"taskIdentifier"]=@(task.taskIdentifier);receipt[@"url"]=url.absoluteString;receipt[@"originalHTTPBodyNil"]=@(bodyIsNil);receipt[@"expectedLength"]=@(expected.length);receipt[@"expectedSHA256"]=dh_n_sha(expected);return [receipt copy];}
}
@interface DHNetworkRetryDelegate:NSObject<NSURLSessionDataDelegate>
@property(strong) dispatch_semaphore_t done;
@property(strong) NSMutableData *responseData;
@property(strong) NSMutableArray *provided;
@property(strong) NSData *retryData;
@property(strong) NSError *error;
@property NSInteger status;
@property BOOL completed;
@end
@implementation DHNetworkRetryDelegate
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task needNewBodyStream:(void (^)(NSInputStream *))completion {
    (void)session;(void)task;NSData *data=self.retryData;
    @synchronized(self){[self.provided addObject:@{@"source":@"needNewBodyStream",@"length":@(data.length),@"sha256":dh_n_sha(data)}];}
    // A fresh ORIGINAL stream for each retry; the fixture does not copy HTTPBody.
    completion([NSInputStream inputStreamWithData:data]);
}
- (void)URLSession:(NSURLSession *)session dataTask:(NSURLSessionDataTask *)task didReceiveData:(NSData *)data {
    (void)session;(void)task;@synchronized(self){if(self.responseData.length+data.length<=65536)[self.responseData appendData:data];}
}
- (void)URLSession:(NSURLSession *)session task:(NSURLSessionTask *)task didCompleteWithError:(NSError *)error {
    (void)session;@synchronized(self){self.completed=YES;self.error=error;self.status=[task.response isKindOfClass:NSHTTPURLResponse.class]?[(NSHTTPURLResponse *)task.response statusCode]:0;}dispatch_semaphore_signal(self.done);
}
@end
static NSDictionary *dh_n_retry(NSURL *url,NSString *token) {
    DHNetworkRetryDelegate *delegate=[DHNetworkRetryDelegate new];delegate.done=dispatch_semaphore_create(0);delegate.responseData=[NSMutableData new];delegate.provided=[NSMutableArray new];delegate.retryData=[[@"IDH_OWNED_STREAM_RETRY_" stringByAppendingString:token] dataUsingEncoding:NSUTF8StringEncoding];
    NSData *first=[[@"IDH_OWNED_STREAM_FIRST_" stringByAppendingString:token] dataUsingEncoding:NSUTF8StringEncoding];
    NSURLSessionConfiguration *configuration=[NSURLSessionConfiguration ephemeralSessionConfiguration];configuration.timeoutIntervalForRequest=6;configuration.timeoutIntervalForResource=10;
    NSURLSession *session=[NSURLSession sessionWithConfiguration:configuration delegate:delegate delegateQueue:nil];
    NSMutableURLRequest *request=[NSMutableURLRequest requestWithURL:url];request.HTTPMethod=@"POST";request.HTTPBodyStream=[NSInputStream inputStreamWithData:first];
    NSURLSessionUploadTask *task=[session uploadTaskWithStreamedRequest:request];[task resume];BOOL completed=dh_n_wait(delegate.done);if(!completed)[task cancel];
    NSDictionary *receipt;@synchronized(delegate){id echo=delegate.responseData.length?[NSJSONSerialization JSONObjectWithData:delegate.responseData options:0 error:NULL]:nil;
        receipt=@{@"completed":@(completed),@"callback":@(delegate.completed),@"taskIdentifier":@(task.taskIdentifier),@"url":url.absoluteString,@"status":@(delegate.status),@"error":dh_n_error(delegate.error),@"providedStreams":[delegate.provided copy],@"initialLength":@(first.length),@"initialSHA256":dh_n_sha(first),@"retryLength":@(delegate.retryData.length),@"retrySHA256":dh_n_sha(delegate.retryData),@"echo":[echo isKindOfClass:NSDictionary.class]?echo:@{}};
    }[session finishTasksAndInvalidate];return receipt;
}
static NSDictionary *dh_n_ws_exchange(NSURLSessionWebSocketTask *task,NSURLSessionWebSocketMessage *message,NSString *label) {
    dispatch_semaphore_t sent=dispatch_semaphore_create(0),received=dispatch_semaphore_create(0);NSMutableDictionary *receipt=[NSMutableDictionary new];
    [task sendMessage:message completionHandler:^(NSError *error){@synchronized(receipt){receipt[@"sendError"]=dh_n_error(error);receipt[@"sendCallback"]=@YES;}dispatch_semaphore_signal(sent);}];
    BOOL sendCompleted=dh_n_wait(sent);
    [task receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage *reply,NSError *error){
        NSData *data=reply?(reply.type==NSURLSessionWebSocketMessageTypeData?reply.data:[reply.string dataUsingEncoding:NSUTF8StringEncoding]):nil;
        @synchronized(receipt){receipt[@"receiveCallback"]=@YES;receipt[@"receiveError"]=dh_n_error(error);receipt[@"messagePresent"]=@(reply!=nil);receipt[@"kind"]=!reply?@"none":(reply.type==NSURLSessionWebSocketMessageTypeData?@"binary":@"text");receipt[@"length"]=@(data.length);receipt[@"sha256"]=dh_n_sha(data?:[NSData data]);}dispatch_semaphore_signal(received);
    }];BOOL receiveCompleted=dh_n_wait(received);
    NSData *expected=message.type==NSURLSessionWebSocketMessageTypeData?message.data:[message.string dataUsingEncoding:NSUTF8StringEncoding];
    @synchronized(receipt){receipt[@"label"]=label;receipt[@"sendCompleted"]=@(sendCompleted);receipt[@"receiveCompleted"]=@(receiveCompleted);receipt[@"expectedLength"]=@(expected.length);receipt[@"expectedSHA256"]=dh_n_sha(expected);return [receipt copy];}
}
static NSDictionary *dh_n_ws(NSURLSession *session,NSURL *url,NSURL *dropURL) {
    NSURLComponents *parts=[NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:YES];parts.scheme=[url.scheme isEqual:@"https"]?@"wss":@"ws";
    NSURLSessionWebSocketTask *task=[session webSocketTaskWithURL:parts.URL];[task resume];
    NSMutableData *binary=[NSMutableData dataWithLength:32768];for(NSUInteger i=0;i<binary.length;i++)((uint8_t *)binary.mutableBytes)[i]=(uint8_t)i;
    NSArray *messages=@[[[NSURLSessionWebSocketMessage alloc]initWithString:@"IDH_OWNED_WS_中文"],[[NSURLSessionWebSocketMessage alloc]initWithData:[NSData dataWithBytes:"\0\1\xffIDH" length:6]],[[NSURLSessionWebSocketMessage alloc]initWithString:@""],[[NSURLSessionWebSocketMessage alloc]initWithData:[NSData data]],[[NSURLSessionWebSocketMessage alloc]initWithData:binary]];
    NSArray *labels=@[@"text",@"binary",@"empty-text",@"empty-binary",@"large-binary"];NSMutableArray *exchanges=[NSMutableArray new];
    for(NSUInteger i=0;i<messages.count;i++){NSDictionary *row=dh_n_ws_exchange(task,messages[i],labels[i]);[exchanges addObject:row];if(![row[@"sendCompleted"]boolValue]||![row[@"receiveCompleted"]boolValue])break;}
    dispatch_semaphore_t pong=dispatch_semaphore_create(0);NSMutableDictionary *ping=[NSMutableDictionary new];
    [task sendPingWithPongReceiveHandler:^(NSError *error){@synchronized(ping){ping[@"error"]=dh_n_error(error);ping[@"callback"]=@YES;}dispatch_semaphore_signal(pong);}];BOOL pingCompleted=dh_n_wait(pong);@synchronized(ping){ping[@"completed"]=@(pingCompleted);}
    [task cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];
    dispatch_semaphore_t failed=dispatch_semaphore_create(0);NSMutableDictionary *afterCancel=[NSMutableDictionary new];
    [task sendMessage:[[NSURLSessionWebSocketMessage alloc]initWithString:@"IDH_OWNED_AFTER_CANCEL"] completionHandler:^(NSError *error){@synchronized(afterCancel){afterCancel[@"error"]=dh_n_error(error);afterCancel[@"callback"]=@YES;}dispatch_semaphore_signal(failed);}];BOOL failureCompleted=dh_n_wait(failed);@synchronized(afterCancel){afterCancel[@"completed"]=@(failureCompleted);}
    NSURLComponents *drop=[NSURLComponents componentsWithURL:dropURL resolvingAgainstBaseURL:YES];drop.scheme=parts.scheme;
    NSURLSessionWebSocketTask *dropTask=[session webSocketTaskWithURL:drop.URL];[dropTask resume];dispatch_semaphore_t dropDone=dispatch_semaphore_create(0);NSMutableDictionary *dropReceipt=[NSMutableDictionary new];
    [dropTask receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage *reply,NSError *error){@synchronized(dropReceipt){dropReceipt[@"callback"]=@YES;dropReceipt[@"messagePresent"]=@(reply!=nil);dropReceipt[@"error"]=dh_n_error(error);}dispatch_semaphore_signal(dropDone);}];BOOL dropCompleted=dh_n_wait(dropDone);[dropTask cancelWithCloseCode:NSURLSessionWebSocketCloseCodeGoingAway reason:nil];@synchronized(dropReceipt){dropReceipt[@"completed"]=@(dropCompleted);dropReceipt[@"taskIdentifier"]=@(dropTask.taskIdentifier);}
    // A timed-out callback may still arrive: snapshot each mutable receipt under
    // its own lock, exactly as the callbacks mutate it. Never race NSDictionary copy.
    NSDictionary *pingSnapshot,*afterCancelSnapshot,*dropSnapshot;
    @synchronized(ping){pingSnapshot=[ping copy];}
    @synchronized(afterCancel){afterCancelSnapshot=[afterCancel copy];}
    @synchronized(dropReceipt){dropSnapshot=[dropReceipt copy];}
    return @{@"url":parts.URL.absoluteString,@"taskIdentifier":@(task.taskIdentifier),@"exchanges":[exchanges copy],@"ping":pingSnapshot,@"afterCancel":afterCancelSnapshot,@"drop":dropSnapshot};
}

NSDictionary *IDHNetworkRunOwnedFixture(NSURL *baseURL) {
    if(NSThread.isMainThread)return @{@"ok":@NO,@"error":@"background queue required; never block the App main run loop"};
    if(![@[@"http",@"https"]containsObject:baseURL.scheme]||!baseURL.host.length)return @{@"ok":@NO,@"error":@"HTTP(S) fixture base URL required"};
    NSString *token=NSUUID.UUID.UUIDString;NSError *ioError=nil;
    NSString *support=NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory,NSUserDomainMask,YES).firstObject;
    NSString *directory=[support stringByAppendingPathComponent:@"IDHNetworkFixture"];
    if(!support.length||![[NSFileManager defaultManager]createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:&ioError])return @{@"ok":@NO,@"error":dh_n_error(ioError),@"stage":@"app-container-create"};
    NSData *small=[[@"IDH_OWNED_HTTP_STREAM_" stringByAppendingString:token]dataUsingEncoding:NSUTF8StringEncoding];
    NSMutableData *large=[NSMutableData dataWithLength:262144];for(NSUInteger i=0;i<large.length;i++)((uint8_t *)large.mutableBytes)[i]=(uint8_t)i;
    NSString *file=[directory stringByAppendingPathComponent:[token stringByAppendingString:@".input"]];
    if(![small writeToFile:file options:NSDataWritingWithoutOverwriting error:&ioError])return @{@"ok":@NO,@"error":dh_n_error(ioError),@"stage":@"app-container-write"};
    NSURLSessionConfiguration *configuration=[NSURLSessionConfiguration ephemeralSessionConfiguration];configuration.timeoutIntervalForRequest=6;configuration.timeoutIntervalForResource=10;NSURLSession *session=[NSURLSession sessionWithConfiguration:configuration];
    NSMutableDictionary *receipt=[@{@"ok":@YES,@"fixture":@"IDH-owned-network-only-v1",@"token":token,@"home":NSHomeDirectory(),@"directory":directory,@"inputFile":file,@"baseURL":baseURL.absoluteString}mutableCopy];
    receipt[@"httpStream"]=dh_n_post(session,dh_n_url(baseURL,@"/echo",token),[NSInputStream inputStreamWithData:small],small,NO);
    receipt[@"httpFileStream"]=dh_n_post(session,dh_n_url(baseURL,@"/echo",[token stringByAppendingString:@"-file"]),[NSInputStream inputStreamWithFileAtPath:file],small,NO);
    receipt[@"httpLargeStream"]=dh_n_post(session,dh_n_url(baseURL,@"/echo",[token stringByAppendingString:@"-large"]),[NSInputStream inputStreamWithData:large],large,NO);
    receipt[@"httpCancellation"]=dh_n_post(session,dh_n_url(baseURL,@"/delay",[token stringByAppendingString:@"-cancel"]),[NSInputStream inputStreamWithData:large],large,YES);
    receipt[@"httpFailure"]=dh_n_post(session,dh_n_url(baseURL,@"/drop",[token stringByAppendingString:@"-drop"]),[NSInputStream inputStreamWithData:small],small,NO);
    receipt[@"httpRetry"]=dh_n_retry(dh_n_url(baseURL,@"/redirect307",[token stringByAppendingString:@"-retry"]),token);
    receipt[@"websocket"]=dh_n_ws(session,dh_n_url(baseURL,@"/ws",token),dh_n_url(baseURL,@"/ws-drop",token));
    [session finishTasksAndInvalidate];
    NSDictionary *retry=receipt[@"httpRetry"],*ws=receipt[@"websocket"],*cancel=receipt[@"httpCancellation"],*failure=receipt[@"httpFailure"];
    BOOL messages=[ws[@"exchanges"]count]==5;
    for(NSDictionary *row in ws[@"exchanges"]){NSString *kind=[row[@"label"]containsString:@"binary"]?@"binary":@"text";messages=messages&&[row[@"sendCompleted"]boolValue]&&[row[@"receiveCompleted"]boolValue]&&[row[@"sendError"][@"code"]intValue]==0&&[row[@"receiveError"][@"code"]intValue]==0&&[row[@"messagePresent"]boolValue]&&[row[@"kind"]isEqual:kind]&&[row[@"length"]isEqual:row[@"expectedLength"]]&&[row[@"sha256"]isEqual:row[@"expectedSHA256"]];}
    NSDictionary *checks=@{@"httpStream":@(dh_n_echo_ok(receipt[@"httpStream"])),@"httpFileStream":@(dh_n_echo_ok(receipt[@"httpFileStream"])),@"httpLargeStream":@(dh_n_echo_ok(receipt[@"httpLargeStream"])),
        @"cancel":@([cancel[@"completed"]boolValue]&&[cancel[@"callback"]boolValue]&&[cancel[@"error"][@"domain"]isEqual:NSURLErrorDomain]&&[cancel[@"error"][@"code"]integerValue]==NSURLErrorCancelled),
        @"httpFailure":@([failure[@"completed"]boolValue]&&[failure[@"callback"]boolValue]&&[failure[@"error"][@"code"]intValue]!=0),
        @"streamRetry":@([retry[@"completed"]boolValue]&&[retry[@"callback"]boolValue]&&[retry[@"providedStreams"]count]>0&&[retry[@"status"]intValue]==200&&[retry[@"error"][@"code"]intValue]==0&&[retry[@"echo"][@"bodySHA256"]isEqual:retry[@"retrySHA256"]]),
        @"wsMessages":@(messages),@"wsPing":@([ws[@"ping"][@"completed"]boolValue]&&[ws[@"ping"][@"callback"]boolValue]&&[ws[@"ping"][@"error"][@"code"]intValue]==0),
        @"wsSendFailure":@([ws[@"afterCancel"][@"completed"]boolValue]&&[ws[@"afterCancel"][@"callback"]boolValue]&&[ws[@"afterCancel"][@"error"][@"code"]intValue]!=0),
        @"wsReceiveFailure":@([ws[@"drop"][@"completed"]boolValue]&&[ws[@"drop"][@"callback"]boolValue]&&![ws[@"drop"][@"messagePresent"]boolValue]&&[ws[@"drop"][@"error"][@"code"]intValue]!=0)};
    BOOL passed=YES;for(NSNumber *value in checks.allValues)passed=passed&&value.boolValue;receipt[@"ok"]=@(passed);receipt[@"checks"]=checks;receipt[@"acceptanceBoundary"]=@"This receipt proves fixture I/O only; captured Agent events must independently match token, task, bytes, types, errors, attempts and truncation.";
    NSString *path=[directory stringByAppendingPathComponent:[token stringByAppendingString:@".json"]];receipt[@"receiptPath"]=path;
    NSData *json=[NSJSONSerialization dataWithJSONObject:receipt options:NSJSONWritingPrettyPrinted error:&ioError];
    if(!json||![json writeToFile:path options:NSDataWritingWithoutOverwriting error:&ioError]){receipt[@"ok"]=@NO;receipt[@"receiptWriteError"]=dh_n_error(ioError);}
    return [receipt copy];
}

static NSDictionary *dh_n_async_result;
static BOOL dh_n_async_running;
static NSString *dh_n_json(NSDictionary *value) {
    NSData *data=[NSJSONSerialization dataWithJSONObject:value options:NSJSONWritingSortedKeys error:NULL];
    return data?[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding]:@"{}";
}
@implementation IDHNetworkOwnedFixture
+ (NSString *)startFixture:(NSString *)baseURL {
    NSURL *url=[baseURL isKindOfClass:NSString.class]?[NSURL URLWithString:baseURL]:nil;
    if(![@[@"http",@"https"]containsObject:url.scheme]||!url.host.length)
        return dh_n_json(@{@"ok":@NO,@"state":@"rejected",@"error":@"HTTP(S) fixture base URL required"});
    NSString *requestToken=NSUUID.UUID.UUIDString;
    @synchronized(self){
        if(dh_n_async_running)return dh_n_json(@{@"ok":@NO,@"state":@"busy",@"requestToken":dh_n_async_result[@"requestToken"]?:@""});
        dh_n_async_running=YES;dh_n_async_result=@{@"state":@"running",@"requestToken":requestToken,@"baseURL":url.absoluteString};
    }
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{@autoreleasepool{
        NSDictionary *result;
        @try{result=IDHNetworkRunOwnedFixture(url);}
        @catch(NSException *error){result=@{@"ok":@NO,@"exception":error.name?:@"",@"reason":error.reason?:@""};}
        @synchronized(self){dh_n_async_result=@{@"state":@"complete",@"requestToken":requestToken,@"receipt":result?:@{}};dh_n_async_running=NO;}
    }});
    return dh_n_json(@{@"ok":@YES,@"state":@"started",@"requestToken":requestToken});
}
+ (NSString *)fixtureResult {
    @synchronized(self){return dh_n_json(dh_n_async_result?:@{@"state":@"idle"});}
}
+ (NSData *)fixtureResultData {
    @synchronized(self){return [NSJSONSerialization dataWithJSONObject:dh_n_async_result?:@{@"state":@"idle"} options:NSJSONWritingSortedKeys error:NULL];}
}
@end
