// Explicit own-App loopback-only test server. No external host, proxy, port
// forwarding, device service, permission/sandbox change or Agent loading.
#import "network_owned_fixture.h"
#import <CommonCrypto/CommonDigest.h>
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#define DHN_LB_LIMIT (2 * 1024 * 1024)
static NSString *lb_sha(NSData *data){unsigned char digest[CC_SHA256_DIGEST_LENGTH];CC_SHA256(data.bytes,(CC_LONG)data.length,digest);NSMutableString *text=[NSMutableString new];for(unsigned i=0;i<sizeof(digest);i++)[text appendFormat:@"%02x",digest[i]];return text;}
static BOOL lb_write(int fd,NSData *data){const uint8_t *bytes=data.bytes;size_t offset=0;while(offset<data.length){ssize_t n=send(fd,bytes+offset,data.length-offset,0);if(n<0&&errno==EINTR)continue;if(n<=0)return NO;offset+=(size_t)n;}return YES;}
static NSData *lb_exact(int fd,NSUInteger length){if(length>DHN_LB_LIMIT)return nil;NSMutableData *data=[NSMutableData dataWithLength:length];NSUInteger offset=0;while(offset<length){ssize_t n=recv(fd,(uint8_t *)data.mutableBytes+offset,length-offset,0);if(n<0&&errno==EINTR)continue;if(n<=0)return nil;offset+=(NSUInteger)n;}return data;}
static NSString *lb_line(int fd){NSMutableData *line=[NSMutableData new];for(unsigned n=0;n<8192;n++){NSData *byte=lb_exact(fd,1);if(!byte)return nil;[line appendData:byte];if(((uint8_t *)byte.bytes)[0]=='\n')return [[NSString alloc]initWithData:line encoding:NSUTF8StringEncoding];}return nil;}
static NSData *lb_json(id value){return [NSJSONSerialization dataWithJSONObject:value options:NSJSONWritingSortedKeys error:NULL];}
static BOOL lb_reply(int fd,NSInteger code,NSDictionary *value){NSData *body=lb_json(value);NSString *header=[NSString stringWithFormat:@"HTTP/1.1 %ld %@\r\nContent-Type: application/json\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n",(long)code,code==200?@"OK":@"Bad Request",(unsigned long)body.length];return lb_write(fd,[header dataUsingEncoding:NSUTF8StringEncoding])&&lb_write(fd,body);}
static BOOL lb_ws_send(int fd,uint8_t opcode,NSData *body){NSMutableData *frame=[NSMutableData new];uint8_t header[10]={0x80|opcode};NSUInteger n=2;if(body.length<126)header[1]=(uint8_t)body.length;else if(body.length<65536){header[1]=126;header[2]=(uint8_t)(body.length>>8);header[3]=(uint8_t)body.length;n=4;}else{header[1]=127;uint64_t length=CFSwapInt64HostToBig((uint64_t)body.length);memcpy(header+2,&length,8);n=10;}[frame appendBytes:header length:n];[frame appendData:body];return lb_write(fd,frame);}

@interface DHNOwnedLoopbackServer:NSObject
@property int listener;
@property uint16_t port;
@property(atomic) BOOL stopped;
@property(strong) NSMutableArray *records;
@property(strong) NSMutableSet<NSNumber *> *clients;
@property(strong) dispatch_group_t handlers;
@property(strong) dispatch_semaphore_t acceptDone;
- (BOOL)start:(NSString **)error;
- (BOOL)stop;
@end
@implementation DHNOwnedLoopbackServer
- (void)record:(NSDictionary *)row{@synchronized(self){if(self.records.count<128)[self.records addObject:row];}}
- (void)websocket:(int)fd path:(NSString *)path headers:(NSDictionary *)headers {
    NSData *key=[[NSData alloc]initWithBase64EncodedString:headers[@"sec-websocket-key"]?:@"" options:0];if(key.length!=16){lb_reply(fd,400,@{@"error":@"invalid websocket key"});return;}
    NSString *acceptInput=[(headers[@"sec-websocket-key"]?:@"")stringByAppendingString:@"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"];NSData *acceptData=[acceptInput dataUsingEncoding:NSUTF8StringEncoding];uint8_t sha[CC_SHA1_DIGEST_LENGTH];CC_SHA1(acceptData.bytes,(CC_LONG)acceptData.length,sha);
    NSString *accept=[[NSData dataWithBytes:sha length:sizeof(sha)]base64EncodedStringWithOptions:0];NSString *response=[NSString stringWithFormat:@"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %@\r\n\r\n",accept];if(!lb_write(fd,[response dataUsingEncoding:NSUTF8StringEncoding]))return;
    [self record:@{@"kind":@"ws-handshake",@"path":path}];
    if([path hasPrefix:@"/ws-drop?"]){[self record:@{@"kind":@"ws-drop",@"path":path}];return;}
    NSMutableData *pending=[NSMutableData new];uint8_t initial=0;
    for(unsigned count=0;count<100&&!self.stopped;count++){
        NSData *head=lb_exact(fd,2);if(!head)return;const uint8_t *bytes=head.bytes;BOOL fin=(bytes[0]&0x80)!=0;uint8_t opcode=bytes[0]&15;uint64_t length=bytes[1]&127;
        if(bytes[0]&0x70||!(bytes[1]&0x80))return;
        if(length==126){NSData *extra=lb_exact(fd,2);if(!extra)return;uint16_t value;memcpy(&value,extra.bytes,2);length=CFSwapInt16BigToHost(value);}else if(length==127){NSData *extra=lb_exact(fd,8);if(!extra)return;memcpy(&length,extra.bytes,8);length=CFSwapInt64BigToHost(length);}
        if(length>DHN_LB_LIMIT||(opcode>=8&&(!fin||length>125)))return;
        NSData *mask=lb_exact(fd,4),*encoded=lb_exact(fd,(NSUInteger)length);if(!mask||!encoded)return;NSMutableData *data=[encoded mutableCopy];for(NSUInteger i=0;i<data.length;i++)((uint8_t *)data.mutableBytes)[i]^=((uint8_t *)mask.bytes)[i%4];
        if(opcode==8){lb_ws_send(fd,8,data);[self record:@{@"kind":@"ws-close",@"path":path}];return;}
        if(opcode==9){lb_ws_send(fd,10,data);[self record:@{@"kind":@"ws-ping",@"path":path,@"length":@(data.length)}];continue;}
        if(opcode==10)continue;
        if((opcode==1||opcode==2)&&!initial)initial=opcode;else if(opcode!=0||!initial)return;
        if(pending.length+data.length>DHN_LB_LIMIT)return;[pending appendData:data];
        if(fin){if(initial==1&&![[NSString alloc]initWithData:pending encoding:NSUTF8StringEncoding])return;
            [self record:@{@"kind":@"ws-message",@"path":path,@"messageType":initial==1?@"text":@"binary",@"length":@(pending.length),@"sha256":lb_sha(pending),@"base64":[[pending subdataWithRange:NSMakeRange(0,MIN(pending.length,(NSUInteger)65536))]base64EncodedStringWithOptions:0]}];
            if(!lb_ws_send(fd,initial,pending))return;pending=[NSMutableData new];initial=0;
        }
    }
}
- (void)handle:(int)fd {
    NSString *line=lb_line(fd);NSArray *parts=[line componentsSeparatedByString:@" "];if(parts.count!=3)return;NSString *method=parts[0],*path=parts[1];NSMutableDictionary *headers=[NSMutableDictionary new];NSUInteger bytes=line.length;
    for(unsigned count=0;count<100;count++){NSString *header=lb_line(fd);if(!header)return;bytes+=header.length;if(bytes>32768)return;if([header isEqual:@"\r\n"])break;NSRange split=[header rangeOfString:@":"];if(split.location==NSNotFound)return;NSString *name=[[header substringToIndex:split.location]lowercaseString];NSString *value=[[header substringFromIndex:split.location+1]stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];if(headers[name])return;headers[name]=value;}
    if([method isEqual:@"GET"]&&[[headers[@"upgrade"]lowercaseString]isEqual:@"websocket"]){[self websocket:fd path:path headers:headers];return;}
    NSMutableData *body=[NSMutableData new];NSString *transfer=[headers[@"transfer-encoding"]lowercaseString],*lengthHeader=headers[@"content-length"];
    if(transfer&&lengthHeader)return;
    if(transfer){if(![transfer isEqual:@"chunked"])return;for(unsigned count=0;count<100000;count++){NSString *sizeLine=lb_line(fd);if(!sizeLine)return;NSString *token=[[sizeLine componentsSeparatedByString:@";"]firstObject];token=[token stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];if(!token.length||[token rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"]invertedSet]].location!=NSNotFound)return;unsigned long long size=0;NSScanner *scanner=[NSScanner scannerWithString:token];if(![scanner scanHexLongLong:&size]||size>DHN_LB_LIMIT||body.length+size>DHN_LB_LIMIT)return;
            if(!size){for(unsigned trailers=0;trailers<100;trailers++){NSString *trailer=lb_line(fd);if(!trailer)return;if([trailer isEqual:@"\r\n"])goto body_complete;}return;}
            NSData *piece=lb_exact(fd,(NSUInteger)size),*ending=lb_exact(fd,2);if(!piece||![ending isEqual:[@"\r\n" dataUsingEncoding:NSUTF8StringEncoding]])return;[body appendData:piece];
        }return;
    }else{if(lengthHeader&&(!lengthHeader.length||[lengthHeader rangeOfCharacterFromSet:[[NSCharacterSet decimalDigitCharacterSet]invertedSet]].location!=NSNotFound))return;unsigned long long length=lengthHeader.longLongValue;if(length>DHN_LB_LIMIT)return;NSData *data=lb_exact(fd,(NSUInteger)length);if(!data)return;[body appendData:data];}
body_complete:;
    NSDictionary *row=@{@"kind":@"http",@"method":method,@"path":path,@"framing":transfer?@"chunked":@"content-length",@"bodyLen":@(body.length),@"bodySHA256":lb_sha(body),@"bodyBase64":[[body subdataWithRange:NSMakeRange(0,MIN(body.length,(NSUInteger)65536))]base64EncodedStringWithOptions:0],@"bodyPreviewTruncated":@(body.length>65536)};[self record:row];
    if([path hasPrefix:@"/drop?"])return;
    if([path hasPrefix:@"/redirect307?"]){NSString *query=[[path componentsSeparatedByString:@"?"]lastObject];NSString *reply=[NSString stringWithFormat:@"HTTP/1.1 307 Temporary Redirect\r\nLocation: /echo?%@\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",query];lb_write(fd,[reply dataUsingEncoding:NSUTF8StringEncoding]);return;}
    if([path hasPrefix:@"/delay?"])[NSThread sleepForTimeInterval:2];lb_reply(fd,200,row);
}
- (BOOL)start:(NSString **)error {
    self.listener=-1;self.records=[NSMutableArray new];self.clients=[NSMutableSet new];self.handlers=dispatch_group_create();self.acceptDone=dispatch_semaphore_create(0);
    int fd=socket(AF_INET,SOCK_STREAM,0);if(fd<0){if(error)*error=@(strerror(errno));return NO;}struct sockaddr_in address={.sin_len=sizeof(address),.sin_family=AF_INET,.sin_port=0,.sin_addr={.s_addr=htonl(INADDR_LOOPBACK)}};
    if(bind(fd,(struct sockaddr *)&address,sizeof(address))||listen(fd,16)){if(error)*error=@(strerror(errno));close(fd);return NO;}socklen_t length=sizeof(address);if(getsockname(fd,(struct sockaddr *)&address,&length)){if(error)*error=@(strerror(errno));close(fd);return NO;}
    self.listener=fd;self.port=ntohs(address.sin_port);dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{@autoreleasepool{
        while(!self.stopped){struct pollfd ready={.fd=fd,.events=POLLIN};int state=poll(&ready,1,250);if(state<0&&errno==EINTR)continue;if(state<=0)continue;int client=accept(fd,NULL,NULL);if(client<0)continue;int noSignal=1;setsockopt(client,SOL_SOCKET,SO_NOSIGPIPE,&noSignal,sizeof(noSignal));struct timeval timeout={.tv_sec=12};setsockopt(client,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));setsockopt(client,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));@synchronized(self){[self.clients addObject:@(client)];}
            dispatch_group_async(self.handlers,dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{@autoreleasepool{@try{[self handle:client];}@catch(__unused NSException *e){}@finally{@synchronized(self){[self.clients removeObject:@(client)];}shutdown(client,SHUT_RDWR);close(client);}}});
        }dispatch_semaphore_signal(self.acceptDone);
    }});return YES;
}
- (BOOL)stop {
    self.stopped=YES;int listener=self.listener;if(listener>=0){shutdown(listener,SHUT_RDWR);close(listener);self.listener=-1;}
    @synchronized(self){for(NSNumber *client in self.clients)shutdown(client.intValue,SHUT_RDWR);}
    BOOL acceptStopped=dispatch_semaphore_wait(self.acceptDone,dispatch_time(DISPATCH_TIME_NOW,3*NSEC_PER_SEC))==0;
    BOOL handlersStopped=dispatch_group_wait(self.handlers,dispatch_time(DISPATCH_TIME_NOW,3*NSEC_PER_SEC))==0;return acceptStopped&&handlersStopped;
}
@end

static NSDictionary *lb_result;
static BOOL lb_running;
@interface IDHNetworkOwnedFixture(OwnAppLoopback)
+ (NSString *)startLoopbackFixture;
+ (NSString *)loopbackFixtureResult;
+ (NSData *)loopbackFixtureResultData;
@end
@implementation IDHNetworkOwnedFixture(OwnAppLoopback)
+ (NSString *)startLoopbackFixture {
    NSString *token=NSUUID.UUID.UUIDString;@synchronized(self){if(lb_running)return @"{\"state\":\"busy\"}";lb_running=YES;lb_result=@{@"state":@"running",@"requestToken":token};}
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{@autoreleasepool{DHNOwnedLoopbackServer *server=[DHNOwnedLoopbackServer new];NSString *error=nil;NSMutableDictionary *result=[@{@"state":@"complete",@"requestToken":token,@"transport":@"own-app-loopback-only; not LAN acceptance"}mutableCopy];
        if([server start:&error]){@try{result[@"receipt"]=IDHNetworkRunOwnedFixture([NSURL URLWithString:[NSString stringWithFormat:@"http://127.0.0.1:%u/",server.port]]);}@catch(NSException *exception){result[@"exception"]=exception.reason?:@"";}result[@"serverStopped"]=@([server stop]);@synchronized(server){result[@"serverEvents"]=[server.records copy];}}
        else{result[@"ok"]=@NO;result[@"serverError"]=error?:@"loopback socket startup failed";}
        @synchronized(self){lb_result=[result copy];lb_running=NO;}
    }});return [[NSString alloc]initWithData:lb_json(@{@"state":@"started",@"requestToken":token}) encoding:NSUTF8StringEncoding];
}
+ (NSString *)loopbackFixtureResult {@synchronized(self){return [[NSString alloc]initWithData:lb_json(lb_result?:@{@"state":@"idle"}) encoding:NSUTF8StringEncoding];}}
+ (NSData *)loopbackFixtureResultData {@synchronized(self){return lb_json(lb_result?:@{@"state":@"idle"});}}
@end
