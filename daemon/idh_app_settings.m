#import "idh_app_settings.h"
#import "../src/core/dh_app_settings_schema.h"
#import "../src/core/dh_capture_schema.h"

static BOOL exact(id value, NSArray *keys) {
    return [value isKindOfClass:NSDictionary.class] && [value count]==keys.count &&
        [[NSSet setWithArray:[value allKeys]] isEqual:[NSSet setWithArray:keys]];
}
static BOOL validBundle(id value) {
    if (![value isKindOfClass:NSString.class] || ![value length] || [value length]>255) return NO;
    NSCharacterSet *allowed=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
    return [value rangeOfCharacterFromSet:allowed.invertedSet].location==NSNotFound &&
        [[NSCharacterSet alphanumericCharacterSet] characterIsMember:[value characterAtIndex:0]];
}
static BOOL revision(id value) { return [value isKindOfClass:NSString.class] && [[NSUUID alloc] initWithUUIDString:value]!=nil; }
static NSDictionary *failed(NSString *error) { return @{@"ok":@NO,@"error":error}; }
static NSArray *generations(NSArray *processes) {
    NSMutableArray *result=[NSMutableArray new];
    for (NSDictionary *process in processes) if (revision(process[@"processGeneration"])) [result addObject:process[@"processGeneration"]];
    return [result sortedArrayUsingSelector:@selector(compare:)];
}

@implementation IDHAppSettings {
    NSString *_path;
    NSMutableDictionary<NSString *,NSDictionary *> *_apps;
    BOOL _readable;
}
- (instancetype)initWithPath:(NSString *)path {
    self=[super init]; if (!self) return nil;
    _path=[path copy]; _apps=[NSMutableDictionary new]; NSError *error=nil;
    NSData *data=[NSData dataWithContentsOfFile:path options:0 error:&error];
    if (!data) { _readable=[error.domain isEqual:NSCocoaErrorDomain] && error.code==NSFileReadNoSuchFileError; return self; }
    if (data.length>8*1024*1024) return self;
    id saved=[NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if (!exact(saved,@[@"schemaVersion",@"apps"]) || ![saved[@"schemaVersion"] isEqual:@DH_APP_SETTINGS_VERSION] ||
        CFGetTypeID((__bridge CFTypeRef)saved[@"schemaVersion"])==CFBooleanGetTypeID() ||
        ![saved[@"apps"] isKindOfClass:NSDictionary.class] || [saved[@"apps"] count]>256) return self;
    for (id bundle in saved[@"apps"]) {
        id entry=saved[@"apps"][bundle];
        if (!validBundle(bundle) || !exact(entry,@[@"revision",@"settings"]) || !revision(entry[@"revision"]) || !DHAppSettingsValidate(entry[@"settings"])) return self;
        _apps[bundle]=@{@"revision":entry[@"revision"],@"settings":DHAppSettingsValidate(entry[@"settings"])};
    }
    _readable=YES; return self;
}
- (BOOL)saveEntry:(NSDictionary *)entry bundle:(NSString *)bundle {
    if (!_readable || (!_apps[bundle] && _apps.count>=256)) return NO;
    NSMutableDictionary *next=[_apps mutableCopy]; next[bundle]=entry;
    NSData *data=[NSJSONSerialization dataWithJSONObject:@{@"schemaVersion":@DH_APP_SETTINGS_VERSION,@"apps":next} options:0 error:NULL];
    if (!data || data.length>8*1024*1024 || ![data writeToFile:_path options:NSDataWritingAtomic error:NULL]) return NO;
    _apps=next; return YES;
}
- (NSDictionary *)deliveryForBundle:(NSString *)bundle {
    if (!_readable || !validBundle(bundle)) return nil;
    NSDictionary *entry=_apps[bundle];
    return @{@"revision":entry[@"revision"] ?: @"0",@"settings":entry[@"settings"] ?: DHAppSettingsDefault()};
}
- (NSDictionary *)snapshotForBundle:(NSString *)bundle processes:(NSArray<NSDictionary *> *)processes {
    if (!validBundle(bundle)) return failed(@"invalid_bundle_id");
    if (!_readable) return failed(@"app_settings_storage_error");
    NSDictionary *desired=[self deliveryForBundle:bundle];
    NSMutableArray *states=[NSMutableArray new]; BOOL allApplied=processes.count>0;
    for (NSDictionary *process in processes) {
        NSDictionary *actual=DHAppSettingsValidate(process[@"appSettings"]);
        BOOL applied=actual && [actual isEqual:desired[@"settings"]] && [process[@"appSettingsRevision"] isEqual:desired[@"revision"]];
        [states addObject:@{@"pid":process[@"pid"] ?: @0,@"processGeneration":process[@"processGeneration"] ?: @"",
            @"agentBuild":process[@"agentBuild"] ?: @"",@"applied":applied?@YES:@NO,
            @"settings":actual ?: (id)NSNull.null,@"appliedRevision":process[@"appSettingsRevision"] ?: @"",
            @"bindings":process[@"captureBindings"] ?: @{}}];
        allApplied &= applied;
    }
    return @{@"ok":@YES,@"bundleId":bundle,@"revision":desired[@"revision"],@"settings":desired[@"settings"],
        @"status":!processes.count?@"offline":allApplied?@"applied":@"pending",@"processes":states,
        @"processGenerations":generations(processes),@"catalogue":DHCaptureCatalogue(),@"maxDocumentBytes":@DH_APP_SETTINGS_MAX_BYTES};
}
- (NSDictionary *)updateForBundle:(NSString *)bundle request:(NSDictionary *)request processes:(NSArray<NSDictionary *> *)processes {
    if (!validBundle(bundle) || [bundle hasPrefix:@"com.apple."] || [bundle isEqual:@"com.iosdecrypthub.manager"]) return failed(@"invalid_bundle_id");
    if (!_readable) return failed(@"app_settings_storage_error");
    if (!exact(request,@[@"revision",@"settings",@"processGenerations"]) ||
        (![request[@"revision"] isEqual:@"0"] && !revision(request[@"revision"])) ||
        ![request[@"processGenerations"] isKindOfClass:NSArray.class] || [request[@"processGenerations"] count]>32) return failed(@"invalid_app_settings");
    for (id generation in request[@"processGenerations"]) if (!revision(generation)) return failed(@"invalid_app_settings");
    if ([[NSSet setWithArray:request[@"processGenerations"]] count] != [request[@"processGenerations"] count]) return failed(@"invalid_app_settings");
    if (![[request[@"processGenerations"] sortedArrayUsingSelector:@selector(compare:)] isEqual:generations(processes)]) return failed(@"stale_generation");
    NSDictionary *current=[self deliveryForBundle:bundle];
    if (![request[@"revision"] isEqual:current[@"revision"]]) {
        NSMutableDictionary *conflict=[[self snapshotForBundle:bundle processes:processes] mutableCopy];
        conflict[@"ok"]=@NO; conflict[@"error"]=@"revision_conflict"; return conflict;
    }
    NSDictionary *settings=DHAppSettingsValidate(request[@"settings"]);
    if (!settings) return failed(@"invalid_app_settings");
    if (![settings isEqual:current[@"settings"]]) {
        NSDictionary *next=@{@"revision":NSUUID.UUID.UUIDString.lowercaseString,@"settings":settings};
        if (![self saveEntry:next bundle:bundle]) return failed(@"app_settings_storage_error");
    }
    return [self snapshotForBundle:bundle processes:processes];
}
@end
