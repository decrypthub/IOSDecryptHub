// Included only by the macOS real-transport fixture, not product code.
#import "ROOT/daemon/idh_session_http.h"
#include <netinet/in.h>
#include <arpa/inet.h>

static NSDictionary *saturationArguments(NSDictionary *agent, NSDictionary *extra) {
    NSMutableDictionary *args=[@{@"bundleId":agent[@"bundleId"],@"processGeneration":agent[@"processGeneration"]} mutableCopy];
    [args addEntriesFromDictionary:extra];return args;
}

static NSDictionary *saturationHTTP(uint16_t port, NSDictionary *agent) {
    int fd=socket(AF_INET,SOCK_STREAM,0);IDHSessionConfigureSocket(fd);
    struct sockaddr_in address={.sin_family=AF_INET,.sin_port=htons(port),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    if(connect(fd,(void *)&address,sizeof(address))){close(fd);return nil;}
    NSDictionary *request=@{@"protocol":@"idh.device/1",@"requestId":NSUUID.UUID.UUIDString,@"operation":@"get_diag",@"arguments":saturationArguments(agent,@{})};
    NSData *json=[NSJSONSerialization dataWithJSONObject:request options:0 error:NULL];
    NSString *header=[NSString stringWithFormat:@"POST /api/device HTTP/1.1\r\nHost: localhost\r\nContent-Length: %lu\r\n\r\n",(unsigned long)json.length];
    NSData *bytes=[header dataUsingEncoding:NSUTF8StringEncoding];IDHSessionWriteBytes(fd,bytes.bytes,bytes.length);IDHSessionWriteBytes(fd,json.bytes,json.length);
    NSMutableData *reply=[NSMutableData new];char buffer[4096];ssize_t count;while((count=recv(fd,buffer,sizeof(buffer),0))>0)[reply appendBytes:buffer length:(NSUInteger)count];close(fd);
    NSRange split=[reply rangeOfData:[@"\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding] options:0 range:NSMakeRange(0,reply.length)];
    return split.location==NSNotFound?nil:[NSJSONSerialization JSONObjectWithData:[reply subdataWithRange:NSMakeRange(NSMaxRange(split),reply.length-NSMaxRange(split))] options:0 error:NULL];
}

static int saturationMain(void) {
    began=NSProcessInfo.processInfo.systemUptime;receiptLock=[NSLock new];receipts=[NSMutableArray new];
    NSString *base=IDHSessionStateDirectory;[[NSFileManager defaultManager] createDirectoryAtPath:base withIntermediateDirectories:YES attributes:nil error:NULL];
    NSMutableArray<NSTask *> *tasks=[NSMutableArray new],*launched=[NSMutableArray new];NSMutableArray<NSDictionary *> *agents=[NSMutableArray new];NSMutableArray *bundles=[NSMutableArray new];
    dispatch_source_t local=nil,http=nil;
    @try {
        NSString *ownExecutable=IDHSessionExecutablePath(getpid());CHECK(ownExecutable);
        for(unsigned i=0;i<8;i++){
            NSString *bundle=[NSString stringWithFormat:@"owned.saturation%u",i];NSString *app=[base stringByAppendingPathComponent:[NSString stringWithFormat:@"Owned%u.app",i]];
            [[NSFileManager defaultManager] createDirectoryAtPath:app withIntermediateDirectories:YES attributes:nil error:NULL];
            [@{@"CFBundleExecutable":@"Owned",@"CFBundleIdentifier":bundle} writeToFile:[app stringByAppendingPathComponent:@"Info.plist"] atomically:YES];
            NSString *path=[app stringByAppendingPathComponent:@"Owned"];CHECK([[NSFileManager defaultManager] copyItemAtPath:ownExecutable toPath:path error:NULL]);
            NSString *g=NSUUID.UUID.UUIDString.lowercaseString;
            NSTask *task=[NSTask new];task.executableURL=[NSURL fileURLWithPath:path];task.arguments=@[@"--agent",g];task.standardOutput=NSFileHandle.fileHandleWithNullDevice;task.standardError=NSFileHandle.fileHandleWithNullDevice;
            [agents addObject:@{@"bundleId":bundle,@"processGeneration":g,@"task":task}];[bundles addObject:bundle];[tasks addObject:task];
        }
        scopeFile=[base stringByAppendingPathComponent:@"scope.plist"];CHECK([@{@"enabledBundles":bundles} writeToFile:scopeFile atomically:YES]);
        IDHSessionService *service=[[IDHSessionService alloc] initWithManagerExecutable:ownExecutable scopePreferences:scopeFile];CHECK(service);
        dispatch_queue_t queue=dispatch_queue_create("owned.saturation.state",DISPATCH_QUEUE_SERIAL);int fd=unixListener();CHECK(fd>=0);local=serve(fd,^(int client){handleLocal(client,service,queue);});CHECK(fixtureStartMach(service,queue));
        int web=socket(AF_INET,SOCK_STREAM,0);struct sockaddr_in address={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};socklen_t size=sizeof(address);
        CHECK(web>=0 && bind(web,(void *)&address,sizeof(address))==0 && listen(web,8)==0 && getsockname(web,(void *)&address,&size)==0);uint16_t port=ntohs(address.sin_port);http=serve(web,^(int client){IDHSessionHandleHTTP(client,service,queue);});
        for(NSTask *task in tasks){CHECK([task launchAndReturnError:NULL]);[launched addObject:task];}
        for(unsigned i=0;i<300 && [health(service,queue)[@"apps"] count]!=8;i++)usleep(20000);
        NSDictionary *initial=health(service,queue);CHECK([initial[@"apps"] count]==8);
        for(NSDictionary *agent in agents){BOOL found=NO;for(NSDictionary *app in initial[@"apps"])if([app[@"processGeneration"] isEqual:agent[@"processGeneration"]])found=[app[@"pid"] intValue]==[agent[@"task"] processIdentifier];CHECK(found);}
        fact(@"eight_actual_Agent_processes",initial);
        NSMutableArray *results=[NSMutableArray arrayWithArray:@[NSNull.null,NSNull.null,NSNull.null,NSNull.null,NSNull.null,NSNull.null,NSNull.null,NSNull.null]];dispatch_group_t waits=dispatch_group_create();NSTimeInterval start=NSProcessInfo.processInfo.systemUptime;
        for(unsigned i=0;i<8;i++)dispatch_group_async(waits,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool{NSDictionary *r=DHDeviceRequest(@"wait_events",saturationArguments(agents[i],@{@"timeout_ms":@12000}));[receiptLock lock];results[i]=r;[receiptLock unlock];}});
        __block NSUInteger admitted=0;
        for(unsigned i=0;i<300 && admitted!=8;i++){dispatch_sync(queue,^{admitted=[[service valueForKey:@"forwards"] count];});usleep(10000);}CHECK(admitted==8);
        // Fast-read get_diag calls on distinct agents: per-generation wait-lane busy
        // cannot produce these rejections; only the shared 8-slot daemon budget rejects them.
        NSMutableArray *excess=[NSMutableArray arrayWithArray:@[NSNull.null,NSNull.null,NSNull.null,NSNull.null]];dispatch_group_t rejected=dispatch_group_create();dispatch_semaphore_t gate=dispatch_semaphore_create(0);
        for(unsigned i=0;i<4;i++)dispatch_group_async(rejected,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool{dispatch_semaphore_wait(gate,DISPATCH_TIME_FOREVER);NSDictionary *r=DHDeviceRequest(@"get_diag",saturationArguments(agents[i],@{}));[receiptLock lock];excess[i]=r;[receiptLock unlock];}});
        for(unsigned i=0;i<4;i++)dispatch_semaphore_signal(gate);
        CHECK(dispatch_group_wait(rejected,dispatch_time(DISPATCH_TIME_NOW,2*NSEC_PER_SEC))==0);
        for(NSDictionary *r in excess)CHECK([r[@"error"][@"code"] isEqual:@"busy"] && [r[@"error"][@"details"][@"maxInFlight"] isEqual:@8]);
        fact(@"four_excess_fast_read_SDK_calls_daemon_busy",@{@"responses":excess,@"admitted":@(admitted)});
        for(unsigned i=4;i<6;i++){NSDictionary *r=saturationHTTP(port,agents[i]);CHECK([r[@"error"][@"code"] isEqual:@"busy"] && [r[@"error"][@"details"][@"maxInFlight"] isEqual:@8]);fact(@"HTTP_shares_the_same_eight_slots",r);}
        NSDictionary *forged=IDHSessionRequest(@{@"action":@"agent_result",@"processGeneration":agents[0][@"processGeneration"],@"id":NSUUID.UUID.UUIDString.lowercaseString,@"result":IDHCapabilitySuccess(@{})});CHECK([forged[@"error"] isEqual:@"stale_generation"]);
        while(NSProcessInfo.processInfo.systemUptime-start<6.2){CHECK([health(service,queue)[@"apps"] count]==8);usleep(100000);}
        fact(@"all_eight_heartbeats_survive_saturation_beyond_TTL",health(service,queue));
        CHECK(dispatch_group_wait(waits,dispatch_time(DISPATCH_TIME_NOW,10*NSEC_PER_SEC))==0);
        NSMutableSet *requestIDs=[NSMutableSet new],*callIDs=[NSMutableSet new],*resultGenerations=[NSMutableSet new];
        for(NSDictionary *r in results){CHECK([r[@"ok"] boolValue] && [r[@"data"][@"waited_ms"] doubleValue]>=11900);[requestIDs addObject:r[@"requestId"]];}
        [receiptLock lock];for(NSDictionary *r in receipts)if([r[@"result"][@"data"][@"timeout"] boolValue]){[callIDs addObject:r[@"id"]];[resultGenerations addObject:r[@"processGeneration"]];}[receiptLock unlock];
        CHECK(requestIDs.count==8 && callIDs.count==8 && resultGenerations.count==8 && [health(service,queue)[@"apps"] count]==8);
        fact(@"eight_real_Agent_results_reach_waiters_without_ID_generation_crosstalk",@{@"responses":results,@"callIds":callIDs.allObjects,@"processGenerations":resultGenerations.allObjects});
        for(unsigned i=0;i<6;i++){NSDictionary *r=IDHSessionRequestWithTimeout(@{@"action":@"device_request",@"request":@{}},IDH_SESSION_DEVICE_REQUEST_TIMEOUT_MS);CHECK(![r[@"ok"] boolValue]);}
        for(unsigned round=0;round<2;round++){
            NSMutableArray *again=[NSMutableArray arrayWithArray:@[NSNull.null,NSNull.null,NSNull.null,NSNull.null]];dispatch_group_t group=dispatch_group_create();
            for(unsigned i=0;i<4;i++)dispatch_group_async(group,dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{@autoreleasepool{NSDictionary *r=DHDeviceRequest(round?@"wait_events":@"get_diag",saturationArguments(agents[i],round?@{@"timeout_ms":@0}:@{@"board":@"file"}));[receiptLock lock];again[i]=r;[receiptLock unlock];}});
            CHECK(dispatch_group_wait(group,dispatch_time(DISPATCH_TIME_NOW,3*NSEC_PER_SEC))==0);
            for(NSDictionary *r in again)CHECK(round?[r[@"ok"] boolValue]:[r[@"error"][@"code"] isEqual:@"operation_exception"]);
            fact(round?@"four_slots_reusable_after_errors_and_exceptions":@"four_structured_RPC_exceptions",@{@"responses":again});
        }
        puts("PASS real8-worker Mach/fileport saturation (declared service-name/euid host seams): eight actual Agent PIDs/generations,4 long calls admitted+4 excess busy,HTTP shares cap,all heartbeats/results alive beyond5s,exact IDs/generations,slots reusable after errors/exceptions");
    } @finally {
        if(local)dispatch_source_cancel(local);fixtureStopMach();if(http)dispatch_source_cancel(http);
        for(NSTask *task in launched)if(task.running)[task terminate];
        for(NSTask *task in launched)[task waitUntilExit];
        NSMutableArray *reaped=[NSMutableArray new];for(NSTask *task in launched){CHECK(!task.running);[reaped addObject:@{@"pid":@(task.processIdentifier),@"exit":@(task.terminationStatus)}];}fact(@"fixture_children_reaped",@{@"children":reaped});
    }
    return 0;
}

int main(int argc,const char **argv) {@autoreleasepool {
    if(argc==3 && !strcmp(argv[1],"--agent")){
        generation=@(argv[2]);runtimeSettings=DHAppSettingsDefault();
        // Fixture-only orphan guard; product timers/deadlines are untouched.
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW,40*NSEC_PER_SEC),dispatch_get_global_queue(QOS_CLASS_DEFAULT,0),^{exit(0);});
        if(!dh_session_agent_start())return 1;dispatch_main();
    }
    if(argc==2 && !strcmp(argv[1],"--saturation"))return saturationMain();
    return one_agent_main();
}}
