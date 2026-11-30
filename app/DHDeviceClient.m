#import "DHDeviceClient.h"
#import "../src/session/idh_session_ipc.h"

NSDictionary *DHDeviceRequest(NSString *operation, NSDictionary *arguments) {
    NSString *requestID = NSUUID.UUID.UUIDString;
    NSDictionary *request = @{@"protocol":@"idh.device/1", @"requestId":requestID,
                              @"operation":operation, @"arguments":arguments};
    NSDictionary *response = IDHSessionRequestWithTimeout(@{@"action":@"device_request", @"request":request},
                                                         IDH_SESSION_DEVICE_REQUEST_TIMEOUT_MS);
    if (!response) {
        NSDictionary *failure = IDHSessionRequestFailureInfo() ?: @{};
        return @{@"protocol":@"idh.device/1", @"requestId":requestID, @"ok":@NO,
                 @"error":@{@"code":@"device_transport_failed", @"message":@"设备本机接口未返回结果",
                              @"details":failure}};
    }
    if ([response isKindOfClass:NSDictionary.class] && DHDeviceStrictBool(response[@"ok"]) &&
        ![response[@"ok"] boolValue] && [response[@"error"] isKindOfClass:NSString.class]) {
        return @{@"protocol":@"idh.device/1", @"requestId":requestID, @"ok":@NO,
                 @"error":@{@"code":@"local_transport_error", @"message":@"设备本机接口调用失败",
                              @"details":@{@"transportCode":response[@"error"]}}};
    }
    if (!DHDeviceResponseIsValid(response, requestID)) {
        return @{@"protocol":@"idh.device/1", @"requestId":requestID, @"ok":@NO,
                 @"error":@{@"code":@"device_protocol_error", @"message":@"设备服务未返回当前请求的有效结果"}};
    }
    return response;
}

NSDictionary *DHDeviceResponseData(NSDictionary *response) {
    return [response[@"ok"] boolValue] && [response[@"data"] isKindOfClass:NSDictionary.class]
        ? response[@"data"] : nil;
}

NSString *DHDeviceErrorText(NSDictionary *response) {
    NSDictionary *error = [response[@"error"] isKindOfClass:NSDictionary.class] ? response[@"error"] : @{};
    NSString *code = [error[@"code"] isKindOfClass:NSString.class] ? error[@"code"] : @"device_unavailable";
    NSString *message = [error[@"message"] isKindOfClass:NSString.class] ? error[@"message"] : @"无法连接设备服务，请在连接页检查状态";
    return [NSString stringWithFormat:@"%@（%@）", message, code];
}
