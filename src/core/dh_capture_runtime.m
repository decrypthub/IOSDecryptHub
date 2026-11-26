#import "dh_capture_schema.h"
#include "dh_capture.h"

NSDictionary *DHCaptureRuntimePolicy(void) {
    int groups[DH_CAP_SUB_COUNT], digests[DH_DIGEST_COUNT]; dh_capture_copy_policy(groups, digests);
    NSMutableDictionary *g = [NSMutableDictionary new], *d = [NSMutableDictionary new];
    for (NSUInteger i = 0; i < DHCaptureGroupKeys().count; i++) g[DHCaptureGroupKeys()[i]] = @(groups[i] != 0);
    for (NSUInteger i = 0; i < DHCaptureDigestKeys().count; i++) d[DHCaptureDigestKeys()[i]] = @(digests[i] != 0);
    return @{@"schemaVersion":@1, @"groups":g, @"digests":d};
}

NSDictionary *DHCaptureApplyRuntimePolicy(NSDictionary *policy) {
    NSDictionary *checked = DHCaptureValidatePolicy(policy);
    if (!checked) return @{@"ok":@NO, @"error":@"invalid_capture_policy"};
    int groups[DH_CAP_SUB_COUNT], digests[DH_DIGEST_COUNT];
    for (NSUInteger i = 0; i < DHCaptureGroupKeys().count; i++) groups[i] = [checked[@"groups"][DHCaptureGroupKeys()[i]] boolValue];
    for (NSUInteger i = 0; i < DHCaptureDigestKeys().count; i++) digests[i] = [checked[@"digests"][DHCaptureDigestKeys()[i]] boolValue];
    int mirrored = dh_capture_apply_policy(groups, digests);
    return @{@"ok":@YES, @"mirrorPersisted":@(mirrored != 0), @"policy":DHCaptureRuntimePolicy()};
}
