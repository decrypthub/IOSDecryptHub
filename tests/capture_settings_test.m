#import <Foundation/Foundation.h>
#include <assert.h>
#import "../daemon/idh_capture_settings.h"
#import "../src/core/dh_capture_schema.h"

static NSDictionary *changed(NSDictionary *base) {
    NSMutableDictionary *p = [base mutableCopy], *d = [base[@"digests"] mutableCopy];
    d[@"MD5"] = @NO; p[@"digests"] = d; return p;
}

int main(int argc, char **argv) {
    assert(argc == 2);
    @autoreleasepool {
        NSString *path = @(argv[1]), *bundle = @"com.idh.fixture";
        [NSFileManager.defaultManager removeItemAtPath:path error:NULL];
        IDHCaptureSettings *store = [[IDHCaptureSettings alloc] initWithPath:path];
        NSDictionary *policy = DHCaptureDefaultPolicy();
        assert(DHCaptureGroupKeys().count == 17 && DHCaptureDigestKeys().count == 8);
        assert([DHCaptureValidatePolicy(policy) isEqual:policy]);
        NSMutableDictionary *bad = [policy mutableCopy]; bad[@"schemaVersion"] = @YES;
        assert(!DHCaptureValidatePolicy(bad));
        bad = [policy mutableCopy]; NSMutableDictionary *flags = [policy[@"groups"] mutableCopy];
        flags[@"DIGEST"] = @2; bad[@"groups"] = flags; assert(!DHCaptureValidatePolicy(bad));
        [store observePolicy:policy bundle:bundle mayAdopt:YES];
        NSDictionary *observed = [store snapshotForBundle:bundle processes:@[]];
        assert([observed[@"ok"] boolValue] && ![observed[@"managed"] boolValue]);
        assert(![store deliveryForBundle:bundle]); // A read-back never silently changes a peer process.
        NSDictionary *newPolicy = changed(policy);
        NSDictionary *saved = [store updateForBundle:bundle request:@{@"revision":observed[@"revision"],@"policy":newPolicy} processes:@[]];
        assert([saved[@"ok"] boolValue] && [saved[@"managed"] boolValue] && [saved[@"status"] isEqual:@"offline"]);
        assert([[store deliveryForBundle:bundle][@"policy"] isEqual:newPolicy]);
        NSDictionary *conflict = [store updateForBundle:bundle request:@{@"revision":observed[@"revision"],@"policy":policy} processes:@[]];
        assert([conflict[@"error"] isEqual:@"revision_conflict"] && [conflict[@"policy"] isEqual:newPolicy]);
        store = [[IDHCaptureSettings alloc] initWithPath:path];
        NSDictionary *restored = [store snapshotForBundle:bundle processes:@[]];
        assert([restored[@"revision"] isEqual:saved[@"revision"]] && [restored[@"policy"] isEqual:newPolicy]);
        NSDictionary *process = @{@"pid":@123,@"processGeneration":@"fixture",@"agentBuild":@"fixture",
            @"capturePolicy":newPolicy,@"captureRevision":saved[@"revision"]};
        assert([[[store snapshotForBundle:bundle processes:@[process]] objectForKey:@"status"] isEqual:@"applied"]);
        NSMutableDictionary *stale = [process mutableCopy]; stale[@"captureRevision"] = @"stale";
        assert([[[store snapshotForBundle:bundle processes:@[stale]] objectForKey:@"status"] isEqual:@"pending"]);
        assert([[[store snapshotForBundle:bundle processes:@[@{@"pid":@124}]] objectForKey:@"status"] isEqual:@"unsupported_agent"]);
        NSDictionary *invalid = [store updateForBundle:bundle request:@{@"revision":saved[@"revision"],@"policy":bad} processes:@[]];
        assert([invalid[@"error"] isEqual:@"invalid_capture_policy"]);
        IDHCaptureSettings *unwritable = [[IDHCaptureSettings alloc] initWithPath:[path stringByAppendingPathComponent:@"missing/file.json"]];
        NSDictionary *failed = [unwritable updateForBundle:bundle request:@{@"revision":@"0",@"policy":policy} processes:@[]];
        assert(![failed[@"ok"] boolValue]);
        [@"not-json" writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:NULL];
        store = [[IDHCaptureSettings alloc] initWithPath:path];
        assert([[[store snapshotForBundle:bundle processes:@[]] objectForKey:@"error"] isEqual:@"capture_storage_error"]);
        [NSFileManager.defaultManager removeItemAtPath:path error:NULL];
        puts("PASS schema, adoption, revision conflict, persistence, real acknowledgements and storage failures");
    }
    return 0;
}
