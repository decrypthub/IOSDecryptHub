#import "dh_capture_schema.h"
#include "dh_capture.h"
#if DH_DEVICE_SESSIONS
#import "dh_event.h"
#import "../session/idh_session_ipc.h"
#endif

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

NSDictionary *DHCaptureUpdateLegacyGroups(NSDictionary *changes) {
    if (![changes isKindOfClass:NSDictionary.class]) return @{@"ok":@NO, @"error":@"invalid_capture_policy"};
    for (NSString *key in changes) {
        NSNumber *flag = changes[key];
        if (![DHCaptureGroupKeys() containsObject:key] || ![flag isKindOfClass:NSNumber.class] ||
            (flag.doubleValue != 0 && flag.doubleValue != 1)) return @{@"ok":@NO, @"error":@"invalid_capture_policy"};
    }
#if DH_DEVICE_SESSIONS
    NSDictionary *snapshot = IDHSessionRequest(@{@"action":@"agent_capture_get", @"processGeneration":DHProcessGeneration()});
    if (![snapshot[@"ok"] boolValue]) return snapshot ?: @{@"ok":@NO, @"error":@"service_unavailable"};
    NSDictionary *base = DHCaptureValidatePolicy(snapshot[@"policy"]);
#else
    NSDictionary *base = DHCaptureRuntimePolicy();
#endif
    if (!base) return @{@"ok":@NO, @"error":@"capture_policy_unavailable"};
    NSMutableDictionary *policy = [base mutableCopy], *groups = [base[@"groups"] mutableCopy];
    [groups addEntriesFromDictionary:changes]; policy[@"groups"] = groups;
#if DH_DEVICE_SESSIONS
    NSDictionary *saved = IDHSessionRequest(@{@"action":@"agent_capture_set", @"processGeneration":DHProcessGeneration(),
        @"settings":@{@"revision":snapshot[@"revision"] ?: @"0", @"policy":policy}});
    if (![saved[@"ok"] boolValue]) return saved ?: @{@"ok":@NO, @"error":@"service_unavailable"};
#endif
    // Only after durable acceptance; the heartbeat reports actual application independently.
    return DHCaptureApplyRuntimePolicy(policy);
}
