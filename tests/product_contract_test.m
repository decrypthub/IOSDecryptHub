#import <Foundation/Foundation.h>
#import "../src/session/idh_product_contract.h"
#include <assert.h>
int main(void) {@autoreleasepool {
 NSDictionary *value=IDHMakeProductContract(@DH_VERSION_STR,@IDH_MIN_SUPPORTED_IOS);
 assert(value.count==6 && [value[@"contractVersion"] isEqual:@3] && [value[@"settingsSchemaVersion"] isEqual:@DH_APP_SETTINGS_VERSION] && [value[@"ipcProtocol"] isEqual:@(IDH_SESSION_PROTOCOL)]);
 assert([value[@"deviceApiVersion"] isEqual:@1]);
 assert([value[@"productVersion"] isEqual:@DH_VERSION_STR] && [value[@"minimumOSVersion"] isEqual:@IDH_MIN_SUPPORTED_IOS]);
 assert(!IDHMakeProductContract(nil,@"15.0") && !IDHMakeProductContract(@"1.29.0",@""));
 NSData *json=[NSJSONSerialization dataWithJSONObject:value options:NSJSONWritingSortedKeys error:NULL];assert(json);fwrite(json.bytes,1,json.length,stdout);putchar(10);
 }return 0;}
