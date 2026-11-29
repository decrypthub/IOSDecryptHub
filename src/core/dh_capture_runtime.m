#include "dh_capture_bindings.h"
#import "dh_capture_schema.h"
#include "dh_capture.h"
#if DH_DEVICE_SESSIONS
#import "dh_event.h"
#import "../session/idh_session_ipc.h"
#endif

NSDictionary *DHCaptureRuntimePolicy(void) {
    int groups[DH_CAP_SUB_COUNT],digests[DH_DIGEST_COUNT],operations[DH_OPERATION_COUNT];
    dh_capture_copy_policy_v2(groups,digests,operations);
    NSMutableDictionary *g=[NSMutableDictionary new];
    for (NSUInteger i=0;i<DHCaptureGroupKeys().count;i++) g[DHCaptureGroupKeys()[i]]=[@{@"enabled":groups[i]?@YES:@NO,@"leaves":[NSMutableDictionary new]} mutableCopy];
    for (NSUInteger i=0;i<DHCaptureDigestKeys().count;i++) g[@"DIGEST"][@"leaves"][DHCaptureDigestKeys()[i]]=digests[i]?@YES:@NO;
    for (int i=0;i<DH_OPERATION_COUNT;i++) {
        NSString *group=@(dh_capture_sub_name(dh_capture_operation_parent(i)));
        g[group][@"leaves"][@(dh_capture_operation_name(i))]=operations[i]?@YES:@NO;
    }
    return @{@"groups":g};
}

NSDictionary *DHCaptureApplyRuntimePolicy(NSDictionary *policy) {
    NSDictionary *checked=DHCaptureValidatePolicy(policy);
    if (!checked) return @{@"ok":@NO,@"error":@"invalid_capture_policy"};
    int groups[DH_CAP_SUB_COUNT],digests[DH_DIGEST_COUNT],operations[DH_OPERATION_COUNT];
    for (NSUInteger i=0;i<DHCaptureGroupKeys().count;i++) groups[i]=[checked[@"groups"][DHCaptureGroupKeys()[i]][@"enabled"] boolValue];
    for (NSUInteger i=0;i<DHCaptureDigestKeys().count;i++) { NSDictionary *leaves=checked[@"groups"][@"DIGEST"][@"leaves"]; digests[i]=[leaves[DHCaptureDigestKeys()[i]] boolValue]; }
    for (int i=0;i<DH_OPERATION_COUNT;i++) { NSDictionary *leaves=checked[@"groups"][@(dh_capture_sub_name(dh_capture_operation_parent(i)))][@"leaves"]; operations[i]=[leaves[@(dh_capture_operation_name(i))] boolValue]; }
    dh_capture_apply_policy_v2(groups,digests,operations);
    return @{@"ok":@YES,@"policy":DHCaptureRuntimePolicy()};
}

NSDictionary *DHCaptureRuntimeBindings(void) {
    NSMutableOrderedSet *names=[NSMutableOrderedSet new];
    for(NSDictionary *group in DHCaptureCatalogue()) { [names addObjectsFromArray:group[@"methods"]];if(group[@"dependencies"]) [names addObjectsFromArray:group[@"dependencies"]]; }
    NSMutableDictionary *report=[NSMutableDictionary new];
    for(NSString *name in names) {int known=0;int ready=dh_capture_original_ready(name.UTF8String,&known);if(known)report[name]=ready?@YES:@NO;}
    return report;
}
