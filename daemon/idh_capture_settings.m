#import "idh_capture_settings.h"
#import "../src/core/dh_capture_schema.h"

static BOOL validBundle(id value) {
    if (![value isKindOfClass:NSString.class] || ![value length] || [value length] > 255) return NO;
    NSCharacterSet *allowed = [NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
    return [value rangeOfCharacterFromSet:allowed.invertedSet].location == NSNotFound &&
        [[NSCharacterSet alphanumericCharacterSet] characterIsMember:[value characterAtIndex:0]];
}

static BOOL validRevision(id value) {
    return [value isKindOfClass:NSString.class] && [[NSUUID alloc] initWithUUIDString:value] != nil;
}

static NSDictionary *failed(NSString *error) { return @{@"ok":@NO, @"error":error}; }

@implementation IDHCaptureSettings {
    NSString *_path;
    NSMutableDictionary<NSString *, NSDictionary *> *_apps;
    BOOL _readable;
}

- (instancetype)initWithPath:(NSString *)path {
    self = [super init]; if (!self) return nil;
    _path = [path copy]; _apps = [NSMutableDictionary new];
    NSError *error = nil;
    NSData *data = [NSData dataWithContentsOfFile:path options:0 error:&error];
    if (!data) {
        _readable = [error.domain isEqualToString:NSCocoaErrorDomain] && error.code == NSFileReadNoSuchFileError;
        return self;
    }
    if (data.length > 512 * 1024) return self;
    NSDictionary *saved = [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (![saved isKindOfClass:NSDictionary.class] || ![saved[@"schemaVersion"] isEqual:@1] ||
        ![saved[@"apps"] isKindOfClass:NSDictionary.class] || [saved[@"apps"] count] > 256) return self;
    for (id bundle in saved[@"apps"]) {
        id entry = saved[@"apps"][bundle];
        if (!validBundle(bundle) || ![entry isKindOfClass:NSDictionary.class] ||
            !validRevision(entry[@"revision"]) || !DHCaptureValidatePolicy(entry[@"policy"]) ||
            ![entry[@"managed"] isKindOfClass:NSNumber.class] ||
            ([entry[@"managed"] doubleValue] != 0 && [entry[@"managed"] doubleValue] != 1)) return self;
        _apps[bundle] = @{@"revision":entry[@"revision"], @"managed":@([entry[@"managed"] boolValue]),
                          @"policy":DHCaptureValidatePolicy(entry[@"policy"])};
    }
    _readable = YES;
    return self;
}

- (BOOL)saveEntry:(NSDictionary *)entry bundle:(NSString *)bundle {
    if (!_readable || (!_apps[bundle] && _apps.count >= 256)) return NO;
    NSMutableDictionary *next = [_apps mutableCopy]; next[bundle] = entry;
    NSData *data = [NSJSONSerialization dataWithJSONObject:@{@"schemaVersion":@1, @"apps":next} options:0 error:NULL];
    if (!data || data.length > 512 * 1024 || ![data writeToFile:_path options:NSDataWritingAtomic error:NULL]) return NO;
    _apps = next;
    return YES;
}

- (void)observePolicy:(NSDictionary *)policy bundle:(NSString *)bundle mayAdopt:(BOOL)mayAdopt {
    NSDictionary *checked = DHCaptureValidatePolicy(policy);
    if (!validBundle(bundle) || !checked || !_readable) return;
    NSDictionary *entry = _apps[bundle];
    // Unmanaged snapshots never override another process. Adoption is only a read-back baseline.
    if ([entry[@"managed"] boolValue] || !mayAdopt || [entry[@"policy"] isEqual:checked]) return;
    [self saveEntry:@{@"revision":NSUUID.UUID.UUIDString.lowercaseString, @"managed":@NO, @"policy":checked} bundle:bundle];
}

- (NSDictionary *)deliveryForBundle:(NSString *)bundle {
    NSDictionary *entry = _apps[bundle];
    return _readable && [entry[@"managed"] boolValue] ?
        @{@"revision":entry[@"revision"], @"policy":entry[@"policy"]} : nil;
}

- (NSDictionary *)snapshotForBundle:(NSString *)bundle processes:(NSArray<NSDictionary *> *)processes {
    if (!validBundle(bundle)) return failed(@"invalid_bundle_id");
    if (!_readable) return failed(@"capture_storage_error");
    NSDictionary *entry = _apps[bundle];
    NSMutableArray *states = [NSMutableArray new];
    BOOL allApplied = processes.count > 0, allSupported = processes.count > 0;
    BOOL differing = NO;
    NSDictionary *observed = nil;
    for (NSDictionary *process in processes) {
        NSDictionary *policy = DHCaptureValidatePolicy(process[@"capturePolicy"]);
        BOOL supported = policy != nil;
        BOOL applied = supported && [entry[@"managed"] boolValue] &&
            [process[@"captureRevision"] isEqual:entry[@"revision"]] && [policy isEqual:entry[@"policy"]];
        NSMutableDictionary *state = [@{@"pid":process[@"pid"] ?: @0,
            @"processGeneration":process[@"processGeneration"] ?: @"", @"agentBuild":process[@"agentBuild"] ?: @"",
            @"supported":@(supported), @"applied":@(applied), @"policy":policy ?: (id)NSNull.null,
            @"appliedRevision":process[@"captureRevision"] ?: @""} mutableCopy];
        if ([process[@"captureBindings"] isKindOfClass:NSDictionary.class]) state[@"bindings"] = process[@"captureBindings"];
        if ([process[@"captureMirrorPersisted"] isKindOfClass:NSNumber.class]) state[@"mirrorPersisted"] = process[@"captureMirrorPersisted"];
        [states addObject:state];
        allApplied &= applied; allSupported &= supported;
        if (policy) { if (observed && ![observed isEqual:policy]) differing = YES; else if (!observed) observed = policy; }
    }
    NSString *status = !processes.count ? @"offline" : !allSupported ? @"unsupported_agent" :
        [entry[@"managed"] boolValue] ? (allApplied ? @"applied" : @"pending") : differing ? @"inconsistent" : @"observed";
    NSDictionary *policy = entry[@"policy"] ?: observed;
    return @{@"ok":@YES, @"bundleId":bundle, @"revision":entry[@"revision"] ?: @"0",
        @"policy":policy ?: (id)NSNull.null, @"managed":entry[@"managed"] ?: @NO,
        @"status":status, @"processes":states, @"catalogue":DHCaptureCatalogue()};
}

- (NSDictionary *)updateForBundle:(NSString *)bundle request:(NSDictionary *)request processes:(NSArray<NSDictionary *> *)processes {
    if (!validBundle(bundle) || [bundle hasPrefix:@"com.apple."] || [bundle isEqualToString:@"com.iosdecrypthub.manager"])
        return failed(@"invalid_bundle_id");
    if (!_readable) return failed(@"capture_storage_error");
    if (![request isKindOfClass:NSDictionary.class] || request.count != 2 ||
        ![request[@"revision"] isKindOfClass:NSString.class]) return failed(@"invalid_capture_settings");
    NSDictionary *entry = _apps[bundle];
    if (![request[@"revision"] isEqual:entry[@"revision"] ?: @"0"]) {
        NSMutableDictionary *conflict = [[self snapshotForBundle:bundle processes:processes] mutableCopy];
        conflict[@"ok"] = @NO; conflict[@"error"] = @"revision_conflict"; return conflict;
    }
    NSDictionary *policy = DHCaptureValidatePolicy(request[@"policy"]);
    if (!policy) return failed(@"invalid_capture_policy");
    if (![entry[@"managed"] boolValue] || ![entry[@"policy"] isEqual:policy]) {
        NSDictionary *next = @{@"revision":NSUUID.UUID.UUIDString.lowercaseString, @"managed":@YES, @"policy":policy};
        if (![self saveEntry:next bundle:bundle]) return failed(@"capture_storage_error");
    }
    return [self snapshotForBundle:bundle processes:processes];
}
@end
