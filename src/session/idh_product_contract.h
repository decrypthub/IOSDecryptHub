#pragma once
#import <Foundation/Foundation.h>
#import "idh_session_ipc.h"
#import "../core/dh_app_settings_schema.h"

#define IDH_PRODUCT_CONTRACT_VERSION 3
static inline NSDictionary *IDHMakeProductContract(NSString *productVersion, NSString *minimumOSVersion) {
    if (![productVersion isKindOfClass:NSString.class] || !productVersion.length ||
        ![minimumOSVersion isKindOfClass:NSString.class] || !minimumOSVersion.length) return nil;
    return @{@"contractVersion":@IDH_PRODUCT_CONTRACT_VERSION,@"settingsSchemaVersion":@DH_APP_SETTINGS_VERSION,
        @"ipcProtocol":@(IDH_SESSION_PROTOCOL),@"deviceApiVersion":@1,@"minimumOSVersion":minimumOSVersion,@"productVersion":productVersion};
}
