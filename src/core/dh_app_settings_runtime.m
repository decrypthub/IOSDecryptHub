#import "dh_app_settings_runtime.h"
#import "dh_app_settings_schema.h"
#import "dh_capture_schema.h"
#import "dh_noise.h"
#import "dh_spoof.h"
#import "log_store.h"

static NSRecursiveLock *settingsLock(void) {
    static NSRecursiveLock *lock; static dispatch_once_t once;
    dispatch_once(&once,^{lock=[NSRecursiveLock new];}); return lock;
}
static NSDictionary *snapshot(void) {
    DHLogStore *store=[DHLogStore shared];
    return @{@"schemaVersion":@DH_APP_SETTINGS_VERSION,@"capture":DHCaptureRuntimePolicy(),
        @"noise":dh_noise_export(),@"spoof":dh_spoof_snapshot(),
        @"logging":@{@"maxEntries":@([store maxPerCategory]),@"maxFileBytes":@([store maxLogFileBytes])}};
}
NSDictionary *DHAppSettingsRuntimeSnapshot(void) {
    NSRecursiveLock *lock=settingsLock();[lock lock];
    @try {return snapshot();} @finally {[lock unlock];}
}
NSDictionary *DHAppSettingsApplyRuntime(NSDictionary *settings) {
    NSDictionary *checked=DHAppSettingsValidate(settings);
    if (!checked) return @{@"ok":@NO,@"error":@"invalid_app_settings"};
    NSRecursiveLock *lock=settingsLock();[lock lock];
    @try {
        NSDictionary *capture=DHCaptureApplyRuntimePolicy(checked[@"capture"]);
        if (![capture[@"ok"] boolValue]) return capture;
        dh_noise_import(checked[@"noise"]); dh_spoof_import(checked[@"spoof"]);
        dh_install_spoof_objc_hooks();
        DHLogStore *store=[DHLogStore shared];
        [store setMaxPerCategory:[checked[@"logging"][@"maxEntries"] unsignedIntegerValue]];
        [store setMaxLogFileBytes:[checked[@"logging"][@"maxFileBytes"] unsignedLongLongValue]];
        NSDictionary *actual=snapshot();
        if (![actual isEqual:checked]) return @{@"ok":@NO,@"error":@"app_settings_apply_failed",@"actual":actual};
        return @{@"ok":@YES,@"settings":actual};
    } @finally {[lock unlock];}
}
