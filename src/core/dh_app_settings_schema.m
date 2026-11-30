#import "dh_app_settings_schema.h"
#import "dh_capture_schema.h"
#import <CoreFoundation/CoreFoundation.h>
#include <math.h>
#include <stdlib.h>

static BOOL exact(id value, NSArray *keys) {
    return [value isKindOfClass:NSDictionary.class] && [value count] == keys.count &&
        [[NSSet setWithArray:[value allKeys]] isEqual:[NSSet setWithArray:keys]];
}
static BOOL flag(id value) {
    return [value isKindOfClass:NSNumber.class] && CFGetTypeID((__bridge CFTypeRef)value) == CFBooleanGetTypeID();
}
static BOOL integer(id value, unsigned long long maximum) {
    if (![value isKindOfClass:NSNumber.class] || flag(value)) return NO;
    double n = [value doubleValue];
    return isfinite(n) && n >= 0 && n <= maximum && floor(n) == n;
}
static BOOL string(id value, NSUInteger maxBytes, BOOL empty) {
    return [value isKindOfClass:NSString.class] && (empty || [value length] > 0) &&
        [value lengthOfBytesUsingEncoding:NSUTF8StringEncoding] <= maxBytes &&
        [value rangeOfString:[NSString stringWithCharacters:(unichar[]){0} length:1]].location == NSNotFound;
}
static BOOL strings(id value) {
    if (![value isKindOfClass:NSArray.class] || [value count] > 128) return NO;
    NSMutableSet *seen = [NSMutableSet new];
    for (id item in value) {
        if (!string(item, 1024, NO) || [seen containsObject:item]) return NO;
        [seen addObject:item];
    }
    return YES;
}
NSArray<NSString *> *DHAppSettingsSections(void) { return @[@"capture",@"noise",@"spoof",@"logging"]; }
NSDictionary *DHAppSpoofDefault(void) {
    return @{@"jb":@{@"on":@YES,@"paths":@[
        @"/Applications/Cydia.app", @"/Applications/Sileo.app", @"/Applications/Zebra.app",
        @"/Applications/Filza.app", @"/Applications/WinterBoard.app", @"/Applications/SBSettings.app",
        // 巨魔/多巴胺生态 + 常见检测写法(注意 B站等 App 会同时查带 s 与不带 s 的 /Application(s))
        @"/Applications/TrollStore.app", @"/Applications/Dopamine.app",
        @"/Application/Cydia.app", @"/Application/Sileo.app", @"/Application/Dopamine.app",
        @"/var/mobile/.installed_trollstore",
        @"/Library/MobileSubstrate", @"/Library/MobileSubstrate/MobileSubstrate.dylib",
        @"/Library/MobileSubstrate/DynamicLibraries",
        @"/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist",
        @"/System/Library/LaunchDaemons/com.ikey.bbot.plist",
        @"/usr/sbin/sshd", @"/usr/bin/ssh", @"/usr/sbin/frida-server",
        @"/usr/bin/cycript", @"/usr/local/bin/cycript", @"/usr/libexec/cydia", @"/usr/libexec/cydia/",
        @"/usr/libexec/sftp-server",
        @"/usr/lib/libjailbreak.dylib", @"/bin/bash", @"/bin/sh",
        @"/etc/apt", @"/private/var/lib/apt", @"/private/var/lib/cydia", @"/private/var/stash",
        @"/private/var/tmp/cydia.log", @"/var/jb", @"/var/binpack",
        // 以下条目取自实测的第三方风控 SDK 检测清单(中国移动 BCE/everisk RiskManage):
        // 它逐条 stat 这些路径, 漏掉任何一条都会被记为「已越狱」。
        @"/.cydia_no_stash", @"/TweakInject/",
        @"/Applications/FlyJB.app", @"/Library/PreferenceBundles/FlyJBPrefs.bundle",
        @"/Library/MobileSubstrate/CydiaSubstrate.dylib",
        @"/Library/MobileSubstrate/DynamicLibraries/Flex.dylib",
        @"/Library/MobileSubstrate/DynamicLibraries/xCon.dylib",
        @"/Library/MobileSubstrate/DynamicLibraries/OTRLocation.dylib",
        @"/etc/ssh/sshd_config", @"/private/etc/ssh/sshd_config",
        @"/etc/apt/sources.list.d/electra.list", @"/etc/apt/sources.list.d/sileo.sources",
        @"/etc/apt/undecimus/undecimus.list",
        @"/private/var/log/syslog", @"/private/var/mobile/Library/SBSettings/Themes",
        @"/jb/", @"/jb/amfid_payload.dylib", @"/jb/jailbreakd.plist",
        @"/jb/libjailbreak.dylib", @"/jb/lzma", @"/jb/offsets.plist",
    ],@"schemes":@[@"cydia", @"sileo", @"zbra", @"filza", @"undecimus", @"activator", @"apt-repo"],@"images":@[
        @"decrypt_helper", @"IOSDecryptHub", @"MobileSubstrate", @"SubstrateLoader", @"SubstrateInserter", @"substrate",
        @"TweakInject", @"libhooker", @"libsubstitute", @"substitute", @"ellekit", @"RocketBootstrap",
        @"cynject", @"libjailbreak", @"Cephei", @"Choicy", @"DynamicLibraries",
        @"CydiaSubstrate", @"FlyJB", @"xCon", @"OTRLocation", @"Veency",
        // 常见检测名单(实测 B站会查这些): 注入框架 / 伪装类 / 抓包与脚本工具
        @"AppSyncUnified", @"Shadow", @"FridaGadget", @"frida", @"libcycript",
        @"dopamine", @"TrollStore", @"IPAPatch",
    ]},
        @"anti_debug":@{@"on":@YES},
        @"device":@{@"on":@NO,@"hw_machine":@"",@"hw_model":@"",@"os_version":@"",@"device_name":@"",@"idfv":@"",@"idfa":@""}};
}
NSDictionary *DHAppSettingsDefault(void) {
    return @{@"schemaVersion":@DH_APP_SETTINGS_VERSION,@"capture":DHCaptureDefaultPolicy(),
        @"noise":@{@"crypto":@{@"enabled":@YES,@"patterns":@[@"MGCopyAnswer",@"iPhone"]},
                    @"sys":@{@"enabled":@YES,@"patterns":@[]}},
        @"spoof":DHAppSpoofDefault(),@"logging":@{@"maxEntries":@2000,@"maxFileBytes":@(50ULL*1024*1024)}};
}
NSDictionary *DHAppSettingsValidate(id value) {
    if (!exact(value,@[@"schemaVersion",@"capture",@"noise",@"spoof",@"logging"]) ||
        !integer(value[@"schemaVersion"],DH_APP_SETTINGS_VERSION) ||
        ![value[@"schemaVersion"] isEqual:@DH_APP_SETTINGS_VERSION] || !DHCaptureValidatePolicy(value[@"capture"])) return nil;
    id noise=value[@"noise"];
    if (!exact(noise,@[@"crypto",@"sys"])) return nil;
    for (NSString *board in @[@"crypto",@"sys"])
        if (!exact(noise[board],@[@"enabled",@"patterns"]) || !flag(noise[board][@"enabled"]) || !strings(noise[board][@"patterns"])) return nil;
    id spoof=value[@"spoof"];
    if (!exact(spoof,@[@"jb",@"anti_debug",@"device"]) ||
        !exact(spoof[@"jb"],@[@"on",@"paths",@"schemes",@"images"]) || !flag(spoof[@"jb"][@"on"]) ||
        !strings(spoof[@"jb"][@"paths"]) || !strings(spoof[@"jb"][@"schemes"]) || !strings(spoof[@"jb"][@"images"]) ||
        !exact(spoof[@"anti_debug"],@[@"on"]) || !flag(spoof[@"anti_debug"][@"on"]) ||
        !exact(spoof[@"device"],@[@"on",@"hw_machine",@"hw_model",@"os_version",@"device_name",@"idfv",@"idfa"]) || !flag(spoof[@"device"][@"on"])) return nil;
    for (NSString *key in @[@"hw_machine",@"hw_model",@"os_version",@"device_name",@"idfv",@"idfa"])
        if (!string(spoof[@"device"][key],256,YES)) return nil;
    for (NSString *key in @[@"idfv",@"idfa"])
        if ([spoof[@"device"][key] length] && ![[NSUUID alloc] initWithUUIDString:spoof[@"device"][key]]) return nil;
    id logging=value[@"logging"];
    if (!exact(logging,@[@"maxEntries",@"maxFileBytes"]) || !integer(logging[@"maxEntries"],20000) || [logging[@"maxEntries"] unsignedLongLongValue] < 1 ||
        !integer(logging[@"maxFileBytes"],2ULL*1024*1024*1024) ||
        ([logging[@"maxFileBytes"] unsignedLongLongValue] > 0 && [logging[@"maxFileBytes"] unsignedLongLongValue] < 4096)) return nil;
    if (![NSJSONSerialization isValidJSONObject:value]) return nil;
    NSData *data=[NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];
    if (!data || data.length > DH_APP_SETTINGS_MAX_BYTES) return nil;
    // Copy all nested containers so caller mutation cannot change an accepted snapshot.
    return [NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
}
NSDictionary *DHAppSettingsImportSections(NSDictionary *current, id document, NSArray *sections) {
    NSDictionary *base=DHAppSettingsValidate(current), *incoming=DHAppSettingsValidate(document);
    if (!base || !incoming || ![sections isKindOfClass:NSArray.class] || !sections.count || sections.count > 4) return nil;
    NSMutableSet *selected=[NSMutableSet new]; NSMutableDictionary *result=[base mutableCopy];
    for (id section in sections) {
        if (![DHAppSettingsSections() containsObject:section] || [selected containsObject:section]) return nil;
        [selected addObject:section]; result[section]=incoming[section];
    }
    return DHAppSettingsValidate(result);
}

NSDictionary *DHDeviceProfileGenerate(void) {
    // Reuse the existing model/hardware pairs; choose one coherent iOS18 profile.
    // This changes reported values only, not physical hardware or the installed OS.
    static const char *models[][3] = {
        {"iPhone 15 Pro", "iPhone16,1", "D83AP"},
        {"iPhone 14", "iPhone14,7", "D27AP"},
        {"iPhone 13", "iPhone14,5", "D17AP"}
    };
    uint32_t i=arc4random_uniform((uint32_t)(sizeof(models)/sizeof(models[0])));
    return @{@"ok":@YES,@"label":@(models[i][0]),@"profile":@{
        @"hw_machine":@(models[i][1]),@"hw_model":@(models[i][2]),
        @"os_version":@"18.2.1",@"device_name":@"iPhone",
        @"idfv":NSUUID.UUID.UUIDString,@"idfa":NSUUID.UUID.UUIDString}};
}
