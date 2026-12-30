#import "idh_session_http.h"
#import "idh_session_service.h"
#import "idh_device_api.h"
#import "idh_device_apps.h"
#import "../src/session/idh_session_ipc.h"
#import "../src/session/idh_process_resource_fence.h"
#include <errno.h>
#include <limits.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>


static void sendHTTPKeepAlive(int fd, int code, NSString *description, NSDictionary *value, BOOL keepAlive);
static void sendHTTP(int fd, int code, NSString *description, NSDictionary *value);
static void sendData(int fd, NSString *type, NSData *body, BOOL keepAlive);

static void sendResult(int fd, NSDictionary *value) {
    BOOL ok = [value[@"ok"] boolValue];
    sendHTTP(fd, ok ? 200 : 400, ok ? @"OK" : @"Error", value);
}

static NSString *targetPath(NSString *target) {
    NSRange split = [target rangeOfString:@"?"];
    return split.location == NSNotFound ? target : [target substringToIndex:split.location];
}

static NSString *targetQuery(NSString *target) {
    NSRange split = [target rangeOfString:@"?"];
    return split.location == NSNotFound ? @"" : [target substringFromIndex:NSMaxRange(split)];
}

static BOOL parseToolsRoute(NSString *path, NSString **bundle, NSString **toolPath) {
    NSArray<NSString *> *parts = [path componentsSeparatedByString:@"/"];
    if (parts.count < 6 || parts.firstObject.length || ![parts[1] isEqualToString:@"api"] ||
        ![parts[2] isEqualToString:@"apps"] || ![parts[4] isEqualToString:@"tools"]) return NO;
    NSString *bundlePart = [parts[3] stringByRemovingPercentEncoding];
    NSString *tool = [[parts subarrayWithRange:NSMakeRange(5, parts.count - 5)] componentsJoinedByString:@"/"];
    if (!bundlePart.length || !tool.length) return NO;
    if (bundle) *bundle = bundlePart;
    if (toolPath) *toolPath = tool;
    return YES;
}

static BOOL parseAppIconRoute(NSString *path, NSString **bundle) {
    NSArray<NSString *> *parts = [path componentsSeparatedByString:@"/"];
    if (parts.count != 5 || parts.firstObject.length || ![parts[1] isEqual:@"api"] ||
        ![parts[2] isEqual:@"apps"] || ![parts[4] isEqual:@"icon"]) return NO;
    NSString *decoded = [parts[3] stringByRemovingPercentEncoding];
    if (!decoded.length) return NO;
    if (bundle) *bundle = decoded;
    return YES;
}

static BOOL allowedToolPath(NSString *toolPath, NSString *method) {
    return IDHProcessHTTPResourceAllowed([@"/api/" stringByAppendingString:toolPath], method);
}

static int connectLoopback(uint16_t port) {
    int upstream = socket(AF_INET, SOCK_STREAM, 0);
    if (upstream < 0) return -1;
    struct timeval timeout = { .tv_sec = 20, .tv_usec = 0 };
    setsockopt(upstream, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    setsockopt(upstream, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
    };
    while (connect(upstream, (struct sockaddr *)&address, sizeof(address)) < 0) {
        if (errno == EINTR) continue;
        close(upstream);
        return -1;
    }
    return upstream;
}

static BOOL processReceiptMatches(NSData *header, NSDictionary *identity) {
    NSString *text = [[NSString alloc] initWithData:header encoding:NSISOLatin1StringEncoding];
    NSArray<NSString *> *lines = [text componentsSeparatedByString:@"\r\n"];
    if (!lines.count || (![lines[0] hasPrefix:@"HTTP/1.1 "] && ![lines[0] hasPrefix:@"HTTP/1.0 "])) return NO;
    NSString *generation = nil, *pid = nil;
    NSUInteger generations = 0, pids = 0;
    for (NSUInteger i = 1; i < lines.count; i++) {
        NSString *line = lines[i];
        if (!line.length || [line hasPrefix:@" "] || [line hasPrefix:@"\t"]) return NO;
        NSRange split = [line rangeOfString:@":"];
        if (split.location == NSNotFound) return NO;
        NSString *name = [line substringToIndex:split.location].lowercaseString;
        NSString *value = [[line substringFromIndex:NSMaxRange(split)] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if ([name isEqual:@"x-idh-process-generation"]) { generation = value;generations++; }
        if ([name isEqual:@"x-idh-process-pid"]) { pid = value;pids++; }
    }
    if (generations != 1 || pids != 1 || ![generation isEqual:identity[@"processGeneration"]] || !pid.length || pid.length > 10) return NO;
    if ([pid rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location != NSNotFound) return NO;
    NSScanner *scanner = [NSScanner scannerWithString:pid];
    unsigned long long number = 0;
    return [scanner scanUnsignedLongLong:&number] && scanner.isAtEnd && number > 1 && number <= INT_MAX && number == [identity[@"pid"] unsignedLongLongValue];
}

static void relayUpstreamResponse(int client, int upstream, NSDictionary *identity) {
    char bytes[16384];
    {
        // Buffer only bounded headers. Neither JSON nor binary bytes from an
        // unproved/port-reused source may escape before validating its receipt.
        NSMutableData *initial = [NSMutableData new];
        NSData *separator = [@"\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding];
        NSRange split = NSMakeRange(NSNotFound, 0);
        while (split.location == NSNotFound && initial.length < 8192) {
            ssize_t count = recv(upstream, bytes, MIN(sizeof(bytes), 8192-initial.length), 0);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) break;
            [initial appendBytes:bytes length:(NSUInteger)count];
            split = [initial rangeOfData:separator options:0 range:NSMakeRange(0, initial.length)];
        }
        if (split.location == NSNotFound || !processReceiptMatches([initial subdataWithRange:NSMakeRange(0, split.location)], identity)) {
            sendHTTP(client, 409, @"Conflict", @{@"ok":@NO,@"error":@"process_source_mismatch"});
            return;
        }
        // Forward actual upstream headers unchanged; never synthesize the
        // expected identity as if it were an observed receiving Agent receipt.
        if (!IDHSessionWriteBytes(client, initial.bytes, initial.length)) return;
    }
    for (;;) {
        ssize_t count = recv(upstream, bytes, sizeof(bytes), 0);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        if (!IDHSessionWriteBytes(client, bytes, (size_t)count)) break;
    }
}

static void serveToolProxy(int fd, NSString *method, NSString *target, NSString *path,
                           NSDictionary<NSString *, NSString *> *headers,
                           NSMutableData *incoming, NSUInteger bodyOffset,
                           IDHSessionService *service, dispatch_queue_t stateQueue) {
    NSString *bundle = nil;
    NSString *toolPath = nil;
    if (!parseToolsRoute(path, &bundle, &toolPath)) {
        sendHTTP(fd, 404, @"Not Found", nil);
        return;
    }
    if (![method isEqualToString:@"GET"] && ![method isEqualToString:@"POST"]) {
        sendHTTP(fd, 405, @"Method Not Allowed", nil);
        return;
    }
    if (!allowedToolPath(toolPath, method)) {
        sendHTTP(fd, 404, @"Not Found", nil);
        return;
    }
    BOOL requiresExplicitGeneration = IDHIsDumpRoute([@"/api/" stringByAppendingString:toolPath]);
    NSDictionary *fence = IDHProcessResourceFenceQuery(targetQuery(target), requiresExplicitGeneration);
    if (![fence[@"ok"] boolValue]) {
        sendHTTP(fd, 400, @"Bad Request", fence);
        return;
    }
    if (headers[@"transfer-encoding"]) {
        sendHTTP(fd, 400, @"Bad Request", nil);
        return;
    }
    unsigned long long length = 0;
    if (headers[@"content-length"]) {
        NSScanner *scanner = [NSScanner scannerWithString:headers[@"content-length"]];
        if (![scanner scanUnsignedLongLong:&length] || !scanner.isAtEnd || length > 1024 * 1024) {
            sendHTTP(fd, 400, @"Bad Request", nil);
            return;
        }
    }
    NSMutableData *body = [NSMutableData dataWithLength:(NSUInteger)length];
    if (length) {
        NSUInteger buffered = MIN((NSUInteger)length, incoming.length - bodyOffset);
        [incoming getBytes:body.mutableBytes range:NSMakeRange(bodyOffset, buffered)];
        if (!IDHSessionReadBytes(fd, (char *)body.mutableBytes + buffered, (size_t)length - buffered)) return;
    }

    __block NSDictionary *identity;
    dispatch_sync(stateQueue, ^{
        NSMutableDictionary *arguments = [@{@"bundleId":bundle} mutableCopy];
        if (fence[@"processGeneration"]) arguments[@"processGeneration"] = fence[@"processGeneration"];
        identity = [service read:@"get_process_identity" arguments:arguments];
    });
    if (![identity[@"ok"] boolValue]) {
        if ([@[@"stale_generation",@"pid_reused",@"process_generation_required",@"not_online"] containsObject:identity[@"error"] ?: @""])
            sendHTTP(fd, 409, @"Conflict", identity);
        else sendResult(fd, identity);
        return;
    }
    NSNumber *portNumber = identity[@"httpPort"];
    if (![portNumber isKindOfClass:NSNumber.class] || portNumber.unsignedIntegerValue < 1024 ||
        portNumber.unsignedIntegerValue > 65535) {
        sendHTTP(fd, 503, @"Service Unavailable", @{@"ok": @NO, @"error": @"process_tools_unavailable"});
        return;
    }
    int upstream = connectLoopback((uint16_t)portNumber.unsignedIntegerValue);
    if (upstream < 0) {
        sendHTTP(fd, 503, @"Service Unavailable", @{@"ok": @NO, @"error": @"process_tools_unreachable"});
        return;
    }

    NSString *query = IDHProcessResourceBoundQuery(targetQuery(target), identity[@"processGeneration"]);
    NSString *upstreamTarget = [NSString stringWithFormat:@"/api/%@%@", toolPath,
                                query.length ? [NSString stringWithFormat:@"?%@", query] : @""];
    NSMutableString *request = [NSMutableString stringWithFormat:
        @"%@ %@ HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nAccept: */*\r\nConnection: close\r\n",
        method, upstreamTarget, (unsigned)portNumber.unsignedIntegerValue];
    if (headers[@"content-type"]) [request appendFormat:@"Content-Type: %@\r\n", headers[@"content-type"]];
    if (length || [method isEqualToString:@"POST"])
        [request appendFormat:@"Content-Length: %llu\r\n", length];
    [request appendString:@"\r\n"];
    NSData *headerData = [request dataUsingEncoding:NSUTF8StringEncoding];
    BOOL sent = IDHSessionWriteBytes(upstream, headerData.bytes, headerData.length);
    if (sent && length) sent = IDHSessionWriteBytes(upstream, body.bytes, body.length);
    if (sent) relayUpstreamResponse(fd, upstream, identity);
    close(upstream);
}

static void serveAppIcon(int fd, NSString *bundle, dispatch_queue_t stateQueue, BOOL keepAlive) {
    // Binary App icons are still consumed by the current computer panel.
    __block NSData *png;
    dispatch_sync(stateQueue, ^{ png = idh_app_icon(bundle); });
    if (png.length) sendData(fd, @"image/png", png, keepAlive);
    else sendHTTPKeepAlive(fd, 404, @"Not Found", nil, keepAlive);
}

static void sendData(int fd, NSString *type, NSData *body, BOOL keepAlive) {
    NSString *connHdr = keepAlive ? @"Connection: keep-alive\r\nKeep-Alive: timeout=15, max=64\r\n" : @"Connection: close\r\n";
    NSString *header = [NSString stringWithFormat:
        @"HTTP/1.1 200 OK\r\nContent-Length: %lu\r\nContent-Type: %@\r\n"
         "Cache-Control: private, max-age=300\r\n%@\r\n",
        (unsigned long)body.length, type, connHdr];
    NSData *data = [header dataUsingEncoding:NSUTF8StringEncoding];
    if (IDHSessionWriteBytes(fd, data.bytes, data.length) && body.length)
        IDHSessionWriteBytes(fd, body.bytes, body.length);
}

static void sendHTTPKeepAlive(int fd, int code, NSString *description, NSDictionary *value, BOOL keepAlive) {
    NSData *body = value ? [NSJSONSerialization dataWithJSONObject:value options:0 error:NULL] : nil;
    NSString *challenge = code == 401 ? @"WWW-Authenticate: Bearer\r\n" : @"";
    NSString *connHdr = keepAlive ? @"Connection: keep-alive\r\nKeep-Alive: timeout=15, max=64\r\n" : @"Connection: close\r\n";
    NSString *header = [NSString stringWithFormat:
        @"HTTP/1.1 %d %@\r\nContent-Length: %lu\r\nContent-Type: application/json\r\n"
         "Cache-Control: no-store\r\n%@%@\r\n",
        code, description, (unsigned long)body.length, connHdr, challenge];
    NSData *data = [header dataUsingEncoding:NSUTF8StringEncoding];
    if (IDHSessionWriteBytes(fd, data.bytes, data.length) && body.length)
        IDHSessionWriteBytes(fd, body.bytes, body.length);
}

static void sendHTTP(int fd, int code, NSString *description, NSDictionary *value) {
    sendHTTPKeepAlive(fd, code, description, value, NO);
}

void IDHSessionHandleHTTP(int fd, IDHSessionService *service, dispatch_queue_t stateQueue) {
    // IDH-05: bounded HTTP/1.1 Keep-Alive loop (up to 64 requests / 15s idle timeout per connection).
    NSMutableData *incoming = [NSMutableData new];
    NSData *separator = [@"\r\n\r\n" dataUsingEncoding:NSUTF8StringEncoding];
    for (int reqIndex = 0; reqIndex < 64; reqIndex++) {
        NSRange end = [incoming rangeOfData:separator options:0 range:NSMakeRange(0, incoming.length)];
        NSTimeInterval idleTimeout = (reqIndex == 0) ? 2.0 : 15.0;
        NSTimeInterval deadline = NSProcessInfo.processInfo.systemUptime + idleTimeout;
        while (end.location == NSNotFound && incoming.length < 8192) {
            NSTimeInterval rem = deadline - NSProcessInfo.processInfo.systemUptime;
            if (rem <= 0) break;
            struct pollfd pfd = {.fd = fd, .events = POLLIN, .revents = 0};
            int pr = poll(&pfd, 1, (int)MIN(rem * 1000.0, 1000.0));
            if (pr < 0 && errno == EINTR) continue;
            if (pr <= 0) {
                if (pr < 0) return;
                continue;
            }
            char bytes[2048];
            ssize_t count = recv(fd, bytes, sizeof(bytes), 0);
            if (count < 0 && errno == EINTR) continue;
            if (count <= 0) return;
            [incoming appendBytes:bytes length:(size_t)count];
            end = [incoming rangeOfData:separator options:0 range:NSMakeRange(0, incoming.length)];
        }
        if (end.location == NSNotFound) {
            if (incoming.length > 0) sendHTTP(fd, 400, @"Bad Request", nil);
            return;
        }
        if (end.location > 8192) {
            sendHTTP(fd, 400, @"Bad Request", nil);
            return;
        }
        NSString *header = [[NSString alloc] initWithData:[incoming subdataWithRange:NSMakeRange(0, end.location)]
                                                 encoding:NSUTF8StringEncoding];
        NSArray<NSString *> *lines = [header componentsSeparatedByString:@"\r\n"];
        NSArray *requestLine = [lines.firstObject componentsSeparatedByString:@" "];
        if (requestLine.count != 3) {
            sendHTTP(fd, 400, @"Bad Request", nil);
            return;
        }
        NSString *method = requestLine[0];
        NSString *target = requestLine[1];
        NSString *httpVer = requestLine[2];
        NSString *path = targetPath(target);
        NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary new];
        BOOL badHeaders = NO;
        for (NSUInteger index = 1; index < lines.count; index++) {
            NSString *line = lines[index];
            NSRange split = [line rangeOfString:@":"];
            if (split.location == NSNotFound) { badHeaders = YES; break; }
            NSString *key = [line substringToIndex:split.location].lowercaseString;
            if (headers[key]) { badHeaders = YES; break; }
            headers[key] = [[line substringFromIndex:NSMaxRange(split)]
                           stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        }
        if (badHeaders) {
            sendHTTP(fd, 400, @"Bad Request", nil);
            return;
        }
        NSString *connVal = headers[@"connection"].lowercaseString ?: @"";
        BOOL clientWantsClose = [connVal containsString:@"close"] ||
            (![httpVer isEqualToString:@"HTTP/1.1"] && ![connVal containsString:@"keep-alive"]);
        BOOL keepAlive = (!clientWantsClose && reqIndex < 63);
        NSUInteger bodyStart = NSMaxRange(end);

        if ([method isEqualToString:@"GET"] && [path isEqualToString:@"/health"]) {
            [incoming replaceBytesInRange:NSMakeRange(0, bodyStart) withBytes:NULL length:0];
            __block NSDictionary *health;
            dispatch_sync(stateQueue, ^{ health = [service health]; });
            sendHTTPKeepAlive(fd, 200, @"OK", health, keepAlive);
            if (!keepAlive) return;
            continue;
        }
        BOOL toolsRoute = parseToolsRoute(path, nil, nil);
        BOOL deviceRoute = [path isEqualToString:@"/api/device"];
        NSString *iconBundle = nil;
        BOOL iconRoute = parseAppIconRoute(path, &iconBundle);
        if (!toolsRoute && !deviceRoute && !iconRoute) {
            sendHTTP(fd, 404, @"Not Found", nil);
            return;
        }
        if ((deviceRoute && ![method isEqualToString:@"POST"]) ||
            (iconRoute && ![method isEqualToString:@"GET"])) {
            sendHTTP(fd, 405, @"Method Not Allowed", nil);
            return;
        }
        if (headers[@"origin"]) {
            sendHTTP(fd, 401, @"Unauthorized", nil);
            return;
        }
        if (toolsRoute) {
            serveToolProxy(fd, method, target, path, headers, incoming, bodyStart, service, stateQueue);
            return;
        }
        if (iconRoute) {
            [incoming replaceBytesInRange:NSMakeRange(0, bodyStart) withBytes:NULL length:0];
            serveAppIcon(fd, iconBundle, stateQueue, keepAlive);
            if (!keepAlive) return;
            continue;
        }
        NSScanner *scanner = [NSScanner scannerWithString:headers[@"content-length"] ?: @""];
        unsigned long long length = 0;
        if (headers[@"transfer-encoding"] || ![scanner scanUnsignedLongLong:&length] || !scanner.isAtEnd ||
            !length || length > IDH_SESSION_MAX_HTTP_REQUEST_BYTES) {
            sendHTTP(fd, 400, @"Bad Request", nil);
            return;
        }
        NSUInteger avail = incoming.length > bodyStart ? (incoming.length - bodyStart) : 0;
        NSUInteger buffered = MIN((NSUInteger)length, avail);
        NSMutableData *body = [NSMutableData dataWithLength:(NSUInteger)length];
        if (buffered > 0) [incoming getBytes:body.mutableBytes range:NSMakeRange(bodyStart, buffered)];
        [incoming replaceBytesInRange:NSMakeRange(0, bodyStart + buffered) withBytes:NULL length:0];
        if (buffered < (NSUInteger)length &&
            !IDHSessionReadBytes(fd, (char *)body.mutableBytes + buffered, (size_t)length - buffered)) {
            return;
        }
        id request = [NSJSONSerialization JSONObjectWithData:body options:0 error:NULL];
        NSDictionary *validated = IDHValidateDeviceRequest(request);
        if (![validated[@"ok"] boolValue]) {
            id requestId = [request isKindOfClass:NSDictionary.class] ? request[@"requestId"] : nil;
            sendHTTPKeepAlive(fd, 400, @"Bad Request", IDHDeviceResponse(requestId, validated), keepAlive);
            if (!keepAlive) return;
            continue;
        }
        // Shared domain service path. Forwarded target work waits outside stateQueue.
        sendHTTPKeepAlive(fd, 200, @"OK", [service deviceRequest:request queue:stateQueue], keepAlive);
        if (!keepAlive) return;
    }
}
