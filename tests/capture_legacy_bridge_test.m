#import <Foundation/Foundation.h>
#include <assert.h>
#import "../daemon/idh_capture_settings.h"
#import "../src/core/dh_capture_schema.h"
#include "../src/core/dh_capture.h"

static IDHCaptureSettings *store;
static NSString *bundle = @"com.idh.bridge.fixture";
static BOOL deny, conflict;
static unsigned calls;
NSString *DHProcessGeneration(void) { return @"fixture-generation"; }

// Exercise the real daemon store and runtime adapter; transport identity itself is a device gate.
NSDictionary *IDHSessionRequest(NSDictionary *message) {
    calls++;
    assert([message[@"processGeneration"] isEqual:DHProcessGeneration()]);
    if (deny) return @{@"ok":@NO, @"error":@"stale_generation"};
    if ([message[@"action"] isEqual:@"agent_capture_get"])
        return [store snapshotForBundle:bundle processes:@[]];
    assert([message[@"action"] isEqual:@"agent_capture_set"]);
    if (conflict) return @{@"ok":@NO, @"error":@"revision_conflict"};
    return [store updateForBundle:bundle request:message[@"settings"] processes:@[]];
}

int main(int argc, char **argv) {
    assert(argc == 2);
    @autoreleasepool {
        NSString *path = @(argv[1]);
        [NSFileManager.defaultManager removeItemAtPath:path error:NULL];
        NSString *mirror = [path stringByAppendingPathExtension:@"conf"];
        [NSFileManager.defaultManager removeItemAtPath:mirror error:NULL];
        dh_capture_load(mirror.fileSystemRepresentation);
        store = [[IDHCaptureSettings alloc] initWithPath:path];
        NSMutableDictionary *policy = [DHCaptureDefaultPolicy() mutableCopy];
        NSMutableDictionary *leaves = [policy[@"digests"] mutableCopy];
        leaves[@"MD5"] = @NO; policy[@"digests"] = leaves;
        [store observePolicy:policy bundle:bundle mayAdopt:YES];
        NSDictionary *result = DHCaptureUpdateLegacyGroups(@{@"HMAC":@NO});
        assert([result[@"ok"] boolValue] && calls == 2);
        assert(!dh_capture_sub_enabled(DH_CAP_HMAC));
        assert(![DHCaptureRuntimePolicy()[@"digests"][@"MD5"] boolValue]);
        assert([[store deliveryForBundle:bundle][@"policy"] isEqual:DHCaptureRuntimePolicy()]);
        NSDictionary *before = DHCaptureRuntimePolicy();
        conflict = YES;
        result = DHCaptureUpdateLegacyGroups(@{@"HMAC":@YES});
        assert([result[@"error"] isEqual:@"revision_conflict"] && [DHCaptureRuntimePolicy() isEqual:before]);
        conflict = NO; deny = YES;
        result = DHCaptureUpdateLegacyGroups(@{@"HMAC":@YES});
        assert([result[@"error"] isEqual:@"stale_generation"] && [DHCaptureRuntimePolicy() isEqual:before]);
        deny = NO;
        unsigned oldCalls = calls;
        assert(![DHCaptureUpdateLegacyGroups(@{@"HMAC":@2})[@"ok"] boolValue] && calls == oldCalls);
        store = [[IDHCaptureSettings alloc] initWithPath:[path stringByAppendingPathComponent:@"missing/config.json"]];
        [store observePolicy:policy bundle:bundle mayAdopt:YES];
        result = DHCaptureUpdateLegacyGroups(@{@"HMAC":@YES});
        assert(![result[@"ok"] boolValue] && [DHCaptureRuntimePolicy() isEqual:before]);
        [NSFileManager.defaultManager removeItemAtPath:path error:NULL];
        [NSFileManager.defaultManager removeItemAtPath:mirror error:NULL];
        puts("PASS legacy writes use daemon CAS, preserve leaves, and never fall back on conflict/identity/storage failure");
    }
    return 0;
}
