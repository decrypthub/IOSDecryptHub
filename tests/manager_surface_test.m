#import <Foundation/Foundation.h>
#import "../app/DHDeviceClient.h"
#import "../app/DHManagerState.h"
static NSDictionary *lastRequest;
static NSUInteger mode;
NSDictionary *IDHSessionRequest(NSDictionary *request) {
    lastRequest=request;
    NSDictionary *domain=request[@"request"];
    if(mode==1)return @{@"ok":@NO,@"error":@"connect_failed"};
    NSMutableDictionary *value=[@{@"protocol":@"idh.device/1",@"requestId":domain[@"requestId"],@"ok":@YES,@"data":@{@"scope":@[@"owned.demo"]}} mutableCopy];
    if(mode==2)value[@"requestId"]=@"another-request";
    if(mode==3)value[@"ok"]=@1;
    return value;
}
int main(void) {
    @autoreleasepool {
        NSDictionary *response=DHDeviceRequest(@"get_injection_scope",@{});
        BOOL pureRequest=[lastRequest[@"action"] isEqual:@"device_request"] &&
            [lastRequest[@"request"][@"operation"] isEqual:@"get_injection_scope"] &&
            !lastRequest[@"request"][@"jsonrpc"] && !lastRequest[@"request"][@"method"];
        BOOL dataExact=[DHDeviceResponseData(response)[@"scope"] isEqual:@[@"owned.demo"]];
        mode=1;response=DHDeviceRequest(@"get_injection_scope",@{});
        BOOL transportError=!DHDeviceResponseData(response) && [response[@"error"][@"code"] isEqual:@"local_transport_error"];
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
        NSDictionary *facts=@{@"localSameDomainRequest":@(pureRequest),@"scopeDataExact":@(dataExact),@"transportErrorPreserved":@(transportError),@"wrongRequestRejected":@(wrongIDRejected),@"numericBoolRejected":@(numericBoolRejected),@"validCatalogue":@(validCatalogue),@"duplicateCatalogueRejected":@(duplicateRejected),@"missingScopeRejected":@(missingScopeRejected),@"scopeOffResidentHonest":@(staleScopeRetainsResident),@"runningNotAssumedInjected":@(runningNotAssumedInjected),@"nextLaunchHonest":@(nextLaunchHonest),@"processGenerationSetExact":@(generationsExact)};
        NSData *json=[NSJSONSerialization dataWithJSONObject:facts options:NSJSONWritingSortedKeys error:NULL];puts([[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding].UTF8String);
        for(NSNumber *fact in facts.allValues)if(!fact.boolValue)return 1;
    }return 0;
}
