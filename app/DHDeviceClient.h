#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>

NS_ASSUME_NONNULL_BEGIN
static inline BOOL DHDeviceStrictBool(id _Nullable value) {
    return [value isKindOfClass:NSNumber.class] &&
        CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID();
}

static inline BOOL DHDeviceResponseIsValid(id _Nullable value, NSString *requestID) {
    if (![value isKindOfClass:NSDictionary.class]) return NO;
    NSDictionary *response = value;
    if (![response[@"protocol"] isEqual:@"idh.device/1"] ||
        ![response[@"requestId"] isEqual:requestID] || !DHDeviceStrictBool(response[@"ok"])) return NO;
    if ([response[@"ok"] boolValue]) return response.count == 4 && !response[@"error"] && [response[@"data"] isKindOfClass:NSDictionary.class];
    if (response.count != 4 || response[@"data"]) return NO;
    NSDictionary *error = response[@"error"];
    return [error isKindOfClass:NSDictionary.class] &&
        [error[@"code"] isKindOfClass:NSString.class] && [error[@"code"] length] &&
        [error[@"message"] isKindOfClass:NSString.class];
}

// Local client for the same device-domain request used by external clients.
// This synchronous transport must be called on a worker queue, never the UI thread.
NSDictionary *DHDeviceRequest(NSString *operation, NSDictionary *arguments);
NSDictionary * _Nullable DHDeviceResponseData(NSDictionary *response);
NSString *DHDeviceErrorText(NSDictionary *response);
NS_ASSUME_NONNULL_END
