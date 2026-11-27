#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
// Local client for the same device-domain request used by external clients.
// This synchronous transport must be called on a worker queue, never the UI thread.
NSDictionary *DHDeviceRequest(NSString *operation, NSDictionary *arguments);
NSDictionary * _Nullable DHDeviceResponseData(NSDictionary *response);
NSString *DHDeviceErrorText(NSDictionary *response);
NS_ASSUME_NONNULL_END
