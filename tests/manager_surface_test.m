#import <Foundation/Foundation.h>
#import "../app/DHDeviceClient.h"
#import "../app/DHManagerState.h"
#import "../src/session/idh_session_ipc.h"
static NSDictionary *lastRequest;
static NSUInteger mode;
static unsigned observedTimeout;
NSDictionary *IDHSessionRequest(NSDictionary *request) {
    lastRequest=request;
    NSDictionary *domain=request[@"request"];
    if(mode==4)return nil;
    if(mode==1)return @{@"ok":@NO,@"error":@"connect_failed"};
    NSMutableDictionary *value=[@{@"protocol":@"idh.device/1",@"requestId":domain[@"requestId"],@"ok":@YES,@"data":@{@"scope":@[@"owned.demo"]}} mutableCopy];
    if(mode==2)value[@"requestId"]=@"another-request";
    if(mode==3)value[@"ok"]=@1;
    return value;
}
NSDictionary *IDHSessionRequestWithTimeout(NSDictionary *request,unsigned timeoutMs) {
    observedTimeout=timeoutMs;return IDHSessionRequest(request);
}
NSDictionary *IDHSessionRequestFailureInfo(void) {
    return mode==4 ? @{@"stage":@"read",@"errno":@60,@"timeout":@YES,@"budgetMs":@(observedTimeout)} : nil;
}
int main(void) {
    @autoreleasepool {
        NSDictionary *response=DHDeviceRequest(@"get_injection_scope",@{});
        BOOL pureRequest=[lastRequest[@"action"] isEqual:@"device_request"] &&
            [lastRequest[@"request"][@"operation"] isEqual:@"get_injection_scope"] &&
            !lastRequest[@"request"][@"jsonrpc"] && !lastRequest[@"request"][@"method"];
        BOOL explicitDomainBudget=observedTimeout==IDH_SESSION_DEVICE_REQUEST_TIMEOUT_MS;
        BOOL dataExact=[DHDeviceResponseData(response)[@"scope"] isEqual:@[@"owned.demo"]];
        mode=1;response=DHDeviceRequest(@"get_injection_scope",@{});
        BOOL transportError=!DHDeviceResponseData(response) && [response[@"error"][@"code"] isEqual:@"local_transport_error"];
        mode=4;response=DHDeviceRequest(@"wait_events",@{@"timeout_ms":@12000});
        BOOL nilIsTransportNotProtocol=[response[@"error"][@"code"] isEqual:@"device_transport_failed"] &&
            [response[@"error"][@"details"][@"timeout"] isEqual:@YES] &&
            [response[@"error"][@"details"][@"budgetMs"] unsignedIntValue]==IDH_SESSION_DEVICE_REQUEST_TIMEOUT_MS;
        mode=2;response=DHDeviceRequest(@"get_injection_scope",@{});BOOL wrongIDRejected=!DHDeviceResponseData(response);
        mode=3;response=DHDeviceRequest(@"get_injection_scope",@{});BOOL numericBoolRejected=!DHDeviceResponseData(response);
        NSDictionary *app=@{@"bundleId":@"owned.demo",@"name":@"Demo",@"running":@YES};
        NSDictionary *catalogue=@{@"apps":@[app],@"scope":@[@"owned.demo"]};
        BOOL validCatalogue=DHManagerCatalogueIsValid(catalogue);
        BOOL duplicateRejected=!DHManagerCatalogueIsValid(@{@"apps":@[app,app],@"scope":@[]});
        BOOL missingScopeRejected=!DHManagerCatalogueIsValid(@{@"apps":@[app]});
        BOOL staleScopeRetainsResident=[DHManagerRuntimeText(NO,YES,@{@"pid":@42}) containsString:@"仍驻留"];
        BOOL runningNotAssumedInjected=[DHManagerRuntimeText(YES,YES,@{}) containsString:@"尚未确认"];
        BOOL nextLaunchHonest=[DHManagerRuntimeText(YES,NO,@{}) containsString:@"下次启动"];
        BOOL generationsExact=[DHManagerProcessGenerations(@[@{@"processGeneration":@"b"},@{@"processGeneration":@"a"},@{@"processGeneration":@"b"}]) isEqual:@[@"a",@"b"]];
        NSDictionary *facts=@{@"localSameDomainRequest":@(pureRequest),@"explicitDomainBudget":@(explicitDomainBudget),@"nilIsTransportNotProtocol":@(nilIsTransportNotProtocol),@"scopeDataExact":@(dataExact),@"transportErrorPreserved":@(transportError),@"wrongRequestRejected":@(wrongIDRejected),@"numericBoolRejected":@(numericBoolRejected),@"validCatalogue":@(validCatalogue),@"duplicateCatalogueRejected":@(duplicateRejected),@"missingScopeRejected":@(missingScopeRejected),@"scopeOffResidentHonest":@(staleScopeRetainsResident),@"runningNotAssumedInjected":@(runningNotAssumedInjected),@"nextLaunchHonest":@(nextLaunchHonest),@"processGenerationSetExact":@(generationsExact)};
        NSData *json=[NSJSONSerialization dataWithJSONObject:facts options:NSJSONWritingSortedKeys error:NULL];puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String);
        for(NSNumber *fact in facts.allValues)if(!fact.boolValue)return 1;
    }return 0;
}
