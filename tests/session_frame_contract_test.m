#import <Foundation/Foundation.h>
#import <dispatch/dispatch.h>
#import "../src/session/idh_session_ipc.h"
#import "../src/session/idh_capability_result.h"
#include <assert.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>

static BOOL exchange(NSDictionary *input) {
    int fds[2]; assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    IDHSessionConfigureSocket(fds[0]); IDHSessionConfigureSocket(fds[1]);
    int writer = fds[0]; __block BOOL written = NO;
    dispatch_semaphore_t done = dispatch_semaphore_create(0);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        written = IDHSessionWriteFrame(writer, input);
        shutdown(writer, SHUT_WR); dispatch_semaphore_signal(done);
    });
    NSDictionary *actual = IDHSessionReadFrame(fds[1]);
    dispatch_semaphore_wait(done, DISPATCH_TIME_FOREVER);
    close(fds[0]); close(fds[1]);
    return written && [actual isEqual:input];
}

static void rejectRaw(uint32_t magic, uint32_t kind, uint32_t length, NSData *body) {
    int fds[2]; assert(socketpair(AF_UNIX, SOCK_STREAM, 0, fds) == 0);
    IDHSessionConfigureSocket(fds[0]); IDHSessionConfigureSocket(fds[1]);
    uint32_t header[] = {htonl(magic), htonl(kind), htonl(length)};
    assert(IDHSessionWriteBytes(fds[0], header, sizeof(header)));
    if (body.length) assert(IDHSessionWriteBytes(fds[0], body.bytes, body.length));
    shutdown(fds[0], SHUT_WR);
    assert(IDHSessionReadFrame(fds[1]) == nil);
    close(fds[0]); close(fds[1]);
}

int main(void) { @autoreleasepool {
    assert(IDH_SESSION_PROTOCOL == 3);
    assert(IDH_SESSION_MAX_EVENT_BYTES == 64 * 1024);
    assert(IDH_SESSION_MAX_TOOL_ARGUMENT_BYTES == 32 * 1024);
    assert(exchange(@{@"action":@"agent_sync", @"events":@[]}));
    NSMutableString *text = [NSMutableString new];
    // Five bounded rings,200 lines,240 bytes; control characters maximize JSON escaping.
    for (NSUInteger i = 0; i < 5 * 200 * 240; i++) [text appendString:@"\x01"];
    NSDictionary *result = IDHCapabilitySuccess(@{@"diag":text});
    NSData *encoded = [NSJSONSerialization dataWithJSONObject:result options:0 error:NULL];
    assert(encoded.length > 1024 * 1024);
    assert(encoded.length <= IDH_SESSION_MAX_TOOL_RESULT_BYTES);
    assert(exchange(@{@"action":@"agent_result", @"id":@"fixture-call", @"result":result}));
    NSString *large = [@"x" stringByPaddingToLength:70 * 1024 withString:@"x" startingAtIndex:0];
    assert(!exchange(@{@"action":@"agent_sync", @"events":@[], @"padding":large}));
    large = [large stringByPaddingToLength:IDH_SESSION_MAX_CONTROL_BYTES + 1 withString:@"x" startingAtIndex:0];
    assert(!exchange(@{@"action":@"agent_result", @"padding":large}));
    rejectRaw(IDH_SESSION_FRAME_MAGIC, IDH_SESSION_FRAME_EVENT, IDH_SESSION_MAX_EVENT_BYTES + 1, nil);
    rejectRaw(IDH_SESSION_FRAME_MAGIC, IDH_SESSION_FRAME_CONTROL, IDH_SESSION_MAX_CONTROL_BYTES + 1, nil);
    rejectRaw(IDH_SESSION_FRAME_MAGIC, 99, 1, nil);
    rejectRaw(1, IDH_SESSION_FRAME_CONTROL, 1, nil);
    rejectRaw(IDH_SESSION_FRAME_MAGIC, IDH_SESSION_FRAME_CONTROL, 0, nil);
    NSData *event = [NSJSONSerialization dataWithJSONObject:@{@"action":@"agent_sync", @"events":@[]} options:0 error:NULL];
    rejectRaw(IDH_SESSION_FRAME_MAGIC, IDH_SESSION_FRAME_CONTROL, (uint32_t)event.length, event);
    NSData *invalid = [@"[]" dataUsingEncoding:NSUTF8StringEncoding];
    rejectRaw(IDH_SESSION_FRAME_MAGIC, IDH_SESSION_FRAME_CONTROL, (uint32_t)invalid.length, invalid);
    invalid = [@"{x" dataUsingEncoding:NSUTF8StringEncoding];
    rejectRaw(IDH_SESSION_FRAME_MAGIC, IDH_SESSION_FRAME_CONTROL, (uint32_t)invalid.length, invalid);
    rejectRaw(IDH_SESSION_FRAME_MAGIC, IDH_SESSION_FRAME_CONTROL, 40, invalid);
    printf("PASS protocol3: exact %lu-byte diagnostic result; event64KiB/control4MiB bounds, pre-allocation header checks, wrong-class/old-frame/truncated/invalid JSON rejection\n", (unsigned long)encoded.length);
} return 0; }
