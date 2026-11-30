#import <Foundation/Foundation.h>
#import "../daemon/idh_device_api.h"
#define CHECK(v) do {if(!(v)){fprintf(stderr,"FAIL line%d: %s\n",__LINE__,#v);return 1;}}while(0)
int main(void){@autoreleasepool{
 NSDictionary *request=@{@"protocol":IDH_DEVICE_PROTOCOL,@"requestId":@"exact-请求",@"operation":@"get_injection_scope",@"arguments":@{}};
 CHECK([IDHValidateDeviceRequest(request)[@"ok"] boolValue]);
 NSMutableDictionary *bad=[request mutableCopy];bad[@"jsonrpc"]=@"2.0";CHECK(![IDHValidateDeviceRequest(bad)[@"ok"] boolValue]);
 for(id value in @[@0,@YES,@[],NSNull.null]){bad=[request mutableCopy];bad[@"requestId"]=value;CHECK(![IDHValidateDeviceRequest(bad)[@"ok"] boolValue]);}
 bad=[request mutableCopy];bad[@"arguments"]=@[];CHECK(![IDHValidateDeviceRequest(bad)[@"ok"] boolValue]);
 bad=[request mutableCopy];bad[@"protocol"]=@"2.0";CHECK(![IDHValidateDeviceRequest(bad)[@"ok"] boolValue]);
 bad=[request mutableCopy];bad[@"operation"]=@"get_scope/other";CHECK(![IDHValidateDeviceRequest(bad)[@"ok"] boolValue]);
 bad=[request mutableCopy];bad[@"arguments"]=@{@"padding":[@"x" stringByPaddingToLength:IDH_DEVICE_REQUEST_LIMIT withString:@"x" startingAtIndex:0]};CHECK(![IDHValidateDeviceRequest(bad)[@"ok"] boolValue]);
 NSDictionary *response=IDHDeviceResponse(request[@"requestId"],IDHCapabilitySuccess(@{@"scope":@[@"owned.demo"]}));
 CHECK([response[@"protocol"] isEqual:IDH_DEVICE_PROTOCOL] && [response[@"requestId"] isEqual:request[@"requestId"]] && [response[@"ok"] boolValue]);CHECK(!response[@"jsonrpc"] && !response[@"content"] && !response[@"structuredContent"] && !response[@"isError"]);
 NSDictionary *failure=IDHDeviceResponse(@"id",IDHCapabilityError(@"stale_generation",nil));CHECK(![failure[@"ok"] boolValue] && [failure[@"error"][@"code"] isEqual:@"stale_generation"]);
 CHECK([IDHDomainFromBusinessResult(@{@"ok":@YES,@"scope":@[]})[@"ok"] boolValue]);CHECK([IDHDomainFromBusinessResult(@{@"ok":@NO,@"error":@"revision_conflict"})[@"error"][@"code"] isEqual:@"revision_conflict"]);
 NSMutableSet *seen=[NSMutableSet new];NSArray *ops=IDHDeviceOperations();CHECK(ops.count==13);
 for(NSDictionary *op in ops){CHECK(![seen containsObject:op[@"name"]]);[seen addObject:op[@"name"]];CHECK(CFGetTypeID((__bridge CFTypeRef)op[@"readOnly"])==CFBooleanGetTypeID());CHECK(CFGetTypeID((__bridge CFTypeRef)op[@"requiresProcess"])==CFBooleanGetTypeID());CHECK(![op[@"requiresProcess"] boolValue] && [op[@"origin"] isEqual:@"device"]);if([@[@"stop_app",@"relaunch_app",@"set_injection_scope",@"clear_app_events",@"set_app_settings",@"set_session_settings"] containsObject:op[@"name"]])CHECK(![op[@"readOnly"] boolValue]);}
 CHECK([seen containsObject:@"stop_app"] && [seen containsObject:@"get_session_settings"] && [seen containsObject:@"set_session_settings"]);
 NSDictionary *huge=IDHDeviceResponse(@"same",IDHCapabilitySuccess(@{@"padding":[@"x" stringByPaddingToLength:IDH_DEVICE_RESPONSE_LIMIT withString:@"x" startingAtIndex:0]}));CHECK(![huge[@"ok"] boolValue] && [huge[@"error"][@"code"] isEqual:@"too_large"] && [huge[@"requestId"] isEqual:@"same"]);
 puts("PASS device API: exact protocol/id, strict shape/UTF8 bounds, domain-only results, original10+3 operations and mutation flags");
}return 0;}
