#pragma once
#import <Foundation/Foundation.h>
#import "../src/session/idh_capability_result.h"
#import "../src/core/dh_capability_validation.h"

#define IDH_DEVICE_PROTOCOL @"idh.device/1"
#define IDH_DEVICE_REQUEST_LIMIT (64 * 1024)
#define IDH_DEVICE_RESPONSE_LIMIT (4 * 1024 * 1024)
NSArray<NSDictionary *> *IDHDeviceOperations(void);
NSDictionary *IDHValidateDeviceRequest(id request);
NSDictionary *IDHDeviceResponse(id requestId, NSDictionary *result);
NSDictionary *IDHDomainFromBusinessResult(NSDictionary *result);
