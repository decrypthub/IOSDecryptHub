"""Exercise real public capability execute/schema -> seven production handlers.

The actual Objective-C/KVC, DHLogStore queue and files, capture atomics, noise
matcher, WebKit task state and Keychain result formatter run on macOS. Discovery
goes only to new test directories. analysis_read_memory is restricted to this
test's live singleton, and kc_query is a synthetic Security boundary: there is
no call to SecItemCopyMatching, no real Keychain access, and no phone activity.
The dispatcher retains exact selected production branch lines and excludes
unrelated operations; this is not a whole Agent/IPC/HTTP or iOS test.
"""
from pathlib import Path
from capability_source import read_capability_source
import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile

parser = argparse.ArgumentParser()
parser.add_argument("--artifacts", type=Path)
args = parser.parse_args()
root = Path(__file__).resolve().parent.parent
out = (args.artifacts or Path(tempfile.mkdtemp(prefix="idh-owned-handlers-"))).resolve()
out.mkdir(parents=True, exist_ok=True)
if sys.platform != "darwin":
    print("SKIP: production Objective-C handlers require macOS Foundation; not PASS")
    raise SystemExit(0)
if os.geteuid() == 0:
    print("FAIL: run non-root; root I/O would not prove the fixture's real permissions")
    raise SystemExit(2)


def function(text, signature):
    start = text.index(signature)
    brace = text.index("{", start)
    depth = 0
    quoted = escaped = False
    for index in range(brace, len(text)):
        char = text[index]
        if quoted:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                quoted = False
            continue
        if char == '"':
            quoted = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if not depth:
                return text[start:index + 1]
    raise AssertionError(signature)


core = read_capability_source(root)
webkit = (root / "src/hooks/behavior/hook_webkit.m").read_text()
keychain = (root / "src/hooks/behavior/hook_keychain.m").read_text()
event = (root / "src/core/dh_event.m").read_text()
prefix = (root / "tests/log_persistence_fixture.m").read_text().split("static void appendEntry(")[0]
prefix = prefix.replace('#import "../src/core/log_store.m"', '#import "' + str(root / "src/core/log_store.m") + '"')
# Use real capture atomics and noise matcher, not the old unrelated leaf shims.
for signature in ["int dh_capture_ready(", "int dh_capture_cat_paused(", "void dh_capture_set_cat_paused(",
                  "BOOL dh_noise_enabled_for_board(", "BOOL dh_noise_matches_for_board(", "DHNoiseBoard dh_noise_board_for_category("]:
    prefix = prefix.replace(function(prefix, signature), "")
prefix = prefix.replace("static int pausedCategories[9];", "")
fixture = prefix + '\n#import <Security/Security.h>\n#import "' + str(root / "tests/owned_handler_input_fixture.h") + '"\n'
fixture += '#import "' + str(root / "src/core/dh_capability_dispatch.h") + '"\n'
fixture += '#import "' + str(root / "src/core/dh_capability_validation.h") + '"\n'
fixture += 'static NSString *fixtureOwnedHome(void){return fixtureDocuments.stringByDeletingLastPathComponent;}\n'
fixture += '#define NSHomeDirectory fixtureOwnedHome\n#import "' + str(root / "src/core/dh_files.m") + '"\n#undef NSHomeDirectory\n'
fixture += function(event, "NSString *DHProcessGeneration(void)") + "\n"
fixture += r'''
static unsigned ownedReads,keychainQueries,dispatches;
static BOOL queryPolicyValid=YES;
static NSString *expectedLogDirectory,*expectedExportDirectory;
static NSArray<NSString *> *fixtureExportSearchPaths(NSSearchPathDirectory directory,NSSearchPathDomainMask domains,BOOL expand){
 (void)domains;(void)expand;
 if(directory!=NSDocumentDirectory || !expectedLogDirectory.length || ![fixtureDocuments.stringByResolvingSymlinksInPath isEqual:expectedLogDirectory])
  [NSException raise:@"REFUSED_NON_TEMP_EXPORT" format:@"export discovery is not the exact test-owned directory"];
 return @[expectedLogDirectory];
}
static int analysis_read_memory(uint64_t address,size_t size,uint8_t *buffer,size_t cap){
 IDHOwnedHandlerInput *value=IDHOwnedHandlerInput.sharedInstance;
 uintptr_t start=(uintptr_t)(__bridge void *)value;size_t count=class_getInstanceSize(value.class);
 if(address<start || address>start+count || size>count-(address-start) || size>cap || size!=8)return -1;
 ownedReads++;memcpy(buffer,(const void *)(uintptr_t)address,size);return (int)size;
}
// Explicit Security seam. Production query construction/loop/fallback and
// attribute/data formatting below are unchanged. Never call the host Keychain.
static OSStatus kc_query(CFDictionaryRef raw,CFTypeRef *result){
 keychainQueries++;NSDictionary *query=(__bridge NSDictionary *)raw;id cls=query[(__bridge id)kSecClass];
 queryPolicyValid &= [query[(__bridge id)kSecUseAuthenticationUI] isEqual:(__bridge id)kSecUseAuthenticationUIFail];
 queryPolicyValid &= [query[(__bridge id)kSecMatchLimit] isEqual:(__bridge id)kSecMatchLimitAll];
 if(CFEqual((__bridge CFTypeRef)cls,kSecClassGenericPassword)){
  NSArray *entries=@[@{(__bridge id)kSecAttrService:@"IDH_PHASE30_OWNED",(__bridge id)kSecAttrAccount:@"alpha",(__bridge id)kSecValueData:[@"P30A" dataUsingEncoding:NSUTF8StringEncoding]},
                    @{(__bridge id)kSecAttrService:@"IDH_PHASE30_OWNED",(__bridge id)kSecAttrAccount:@"beta",(__bridge id)kSecValueData:[@"P30B" dataUsingEncoding:NSUTF8StringEncoding]}];
  *result=CFBridgingRetain(entries);return errSecSuccess;
 }
 if(CFEqual((__bridge CFTypeRef)cls,kSecClassInternetPassword)){
  if(query[(__bridge id)kSecReturnData])return errSecInteractionNotAllowed;
  *result=CFBridgingRetain(@[@{(__bridge id)kSecAttrServer:@"owned.invalid",(__bridge id)kSecAttrAccount:@"attributes-only"}]);return errSecSuccess;
 }
 return errSecItemNotFound;
}
'''
for signature in ["static NSString *kc_class_short(", "static NSDictionary *kc_item_dict(", "NSDictionary *dh_keychain_items("]:
    fixture += function(keychain, signature) + "\n"
start = webkit.index("static _Atomic int g_dh_wk_probe_enabled")
end = webkit.index(";", webkit.index("static NSRecursiveLock *g_dh_wk_probe_lock", start)) + 1
fixture += webkit[start:end] + "\n"
start = webkit.index("static void dh_wk_probe_ensure_lock(void)")
fixture += webkit[start:webkit.index("static NSString *dh_wk_url_of", start)] + "\n"
fixture += "NSInteger dh_log_category_count(void){return 9;}\n"
for signature in ["static NSDictionary *tool_ok(", "static NSDictionary *tool_err(", "static NSInteger category_from_string(",
                  "static DHNoiseBoard noise_board_from(", "static NSDictionary *tool_objc_dump_ivars(",
                  "static NSError *dh_objc_export_io_error(", "static BOOL dh_objc_export_directory(",
                  "static NSString *dh_objc_export_path(", "static BOOL dh_objc_export_write(",
                  "static NSString *dh_objc_export_relative_path(",
                  "static NSDictionary *tool_objc_export_data(", "static NSDictionary *tool_list_keychain_items(",
                  "static NSDictionary *tool_set_pause(", "static NSDictionary *tool_clear_events(",
                  "static NSDictionary *tool_clear_noise(", "static NSDictionary *tool_set_webkit_probe(",
                  "NSArray<NSDictionary *> *DHCapabilityOperationDefinitions(void)"]:
    if signature == "static NSDictionary *tool_objc_export_data(":
        fixture += "#define NSSearchPathForDirectoriesInDomains fixtureExportSearchPaths\n"
    if signature == "static NSString *dh_objc_export_relative_path(":
        fixture += "#define NSHomeDirectory fixtureOwnedHome\n"
    fixture += function(core, signature) + "\n"
    if signature == "static NSString *dh_objc_export_relative_path(":
        fixture += "#undef NSHomeDirectory\n"
    if signature == "static NSDictionary *tool_objc_export_data(":
        fixture += "#undef NSSearchPathForDirectoriesInDomains\n"
selected = ["objc_dump_ivars", "objc_export_data", "list_keychain_items", "set_pause", "clear_events", "clear_noise", "set_webkit_probe"]
fixture += "static NSDictionary *dispatch_tool_guarded(NSString *name,NSDictionary *args){dispatches++;\n"
for name in selected:
    line = next(line for line in core.splitlines() if ('if ([name isEqualToString:@"' + name + '"])') in line)
    fixture += line + "\n"
fixture += 'return IDHCapabilityError(@"fixture_unselected_operation",nil);}\n@implementation DHCapabilityDispatcher\n'
fixture += function(core, "+ (NSArray<NSDictionary *> *)operations") + "\n"
fixture += function(core, "+ (NSDictionary *)execute:") + "\n@end\n"
fixture += r'''
static NSMutableArray *calls,*checks;
static void check(NSString *name,BOOL condition){[checks addObject:@{@"name":name,@"pass":@(condition)}];}
static NSDictionary *invoke(NSString *name,NSDictionary *args){
 NSDictionary *r=[DHCapabilityDispatcher execute:name arguments:args];
 [calls addObject:@{@"operation":name,@"arguments":args,@"result":r}];return r;
}
static BOOL ownedDownloadMatches(NSDictionary *reply,NSString *expectedPath,NSData *expectedBytes){
 NSString *homePrefix=[fixtureOwnedHome() stringByAppendingString:@"/"];
 if(![expectedPath hasPrefix:homePrefix])return NO;
 NSString *relative=reply[@"data"][@"relativePath"];
 if(![relative isEqual:[expectedPath substringFromIndex:homePrefix.length]])return NO;
 NSString *resolved=dh_files_resolve_file(relative,NULL);struct stat actual,download;
 if(!resolved || stat(expectedPath.fileSystemRepresentation,&actual) || stat(resolved.fileSystemRepresentation,&download) ||
    actual.st_dev!=download.st_dev || actual.st_ino!=download.st_ino)return NO;
 return [[NSData dataWithContentsOfFile:resolved] isEqual:expectedBytes];
}
static DHLogEntry *append(NSString *label,DHCategory cat){
 DHLogEntry *e=[DHLogEntry new];e.category=cat;e.algorithm=label;e.operation=@"fixture";
 e.timestamp=@"fixture";e.callStack=@"";e.input=[label dataUsingEncoding:NSUTF8StringEncoding];
 [DHLogStore.shared append:e];[DHLogStore.shared flush];return e;
}
static NSMutableDictionary *probe(BOOL enabled){return [@{@"process_generation":DHProcessGeneration(),@"enabled":@(enabled),@"redact":@YES,@"allow":@[@"owned.invalid"],@"deny":@[]} mutableCopy];}
int main(int argc,const char *argv[]){@autoreleasepool{
 if(argc!=2)return 64;NSString *base=@(argv[1]);fixtureDocuments=[base stringByAppendingPathComponent:@"Documents"];
 fixtureSupport=[base stringByAppendingPathComponent:@"Library/Application Support"];fixtureBundle=@"owned.phase30.handlers";
 [[NSFileManager defaultManager] createDirectoryAtPath:fixtureDocuments withIntermediateDirectories:YES attributes:nil error:NULL];
 [[NSFileManager defaultManager] createDirectoryAtPath:fixtureSupport withIntermediateDirectories:YES attributes:nil error:NULL];
 // Fail before invoking any handler if either export path is not test-owned,
 // already exists (including a dangling symlink), or can alias real Documents.
 expectedLogDirectory=fixtureDocuments.stringByResolvingSymlinksInPath;
 NSString *resolvedBase=base.stringByResolvingSymlinksInPath;
 NSString *trustedPrefix=[[@"/tmp" stringByResolvingSymlinksInPath] stringByAppendingPathComponent:@"idh-phase30-handlers-"];
 if(![expectedLogDirectory isEqual:[resolvedBase stringByAppendingPathComponent:@"Documents"]] || ![resolvedBase hasPrefix:trustedPrefix]){fprintf(stderr,"REFUSED non-temporary export root: base=%s directory=%s trusted=%s\n",resolvedBase.UTF8String,expectedLogDirectory.UTF8String,trustedPrefix.UTF8String);return 65;}
 fixtureDocuments=expectedLogDirectory;
 // b794 uses the already selected persistent root and actual process generation,
 // not an independent NSSearchPath discovery inside the export handler.
 expectedExportDirectory=[[expectedLogDirectory stringByAppendingPathComponent:@"exports"] stringByAppendingPathComponent:DHProcessGeneration()];
 NSString *expectedDataPath=[expectedExportDirectory stringByAppendingPathComponent:@"idh_phase30_owned_input_20261128.bin"];
 NSString *expectedLabelPath=[expectedExportDirectory stringByAppendingPathComponent:@"idh_phase30_owned_label_20261128.bin"];
 struct stat initialStat;errno=0;BOOL dataAbsent=lstat(expectedDataPath.fileSystemRepresentation,&initialStat)<0 && errno==ENOENT;
 errno=0;BOOL labelAbsent=lstat(expectedLabelPath.fileSystemRepresentation,&initialStat)<0 && errno==ENOENT;
 if(!dataAbsent || !labelAbsent){fprintf(stderr,"REFUSED existing export path; no handler invoked\n");return 65;}
 setenv("DH_LOG_DIR",fixtureDocuments.fileSystemRepresentation,1);dh_capture_init();dh_noise_init();dh_webkit_probe_reset();
 Method bundle=class_getInstanceMethod(NSBundle.class,@selector(bundleIdentifier));method_setImplementation(bundle,(IMP)fixtureBundleIdentifier);
 calls=[NSMutableArray new];checks=[NSMutableArray new];[IDHOwnedHandlerInput prepareFixture];
 IDHOwnedHandlerInput *object=IDHOwnedHandlerInput.sharedInstance;DHLogStore *store=DHLogStore.shared;
 NSDictionary *persistence=store.pipelineStats[@"persistence"];
 if(![persistence[@"directory"] isEqual:expectedLogDirectory] || [persistence[@"currentFailed"] boolValue]){fprintf(stderr,"REFUSED persistence outside exact writable test-owned root\n");return 65;}
 NSString *address=[NSString stringWithFormat:@"0x%llx",(unsigned long long)(uintptr_t)(__bridge void *)object];
 NSArray *names=@[@"objc_dump_ivars",@"objc_export_data",@"list_keychain_items",@"set_pause",@"clear_events",@"clear_noise",@"set_webkit_probe"];
 NSArray *valid=@[@{@"class":@"IDHOwnedHandlerInput",@"shared":@YES,@"max_bytes":@16},
  @{@"class":@"IDHOwnedHandlerInput",@"shared":@YES,@"ivar":@"_payload",@"name":@"idh_phase30_owned_input_20261128.bin"},
  @{@"limit":@1},@{@"paused":@YES,@"category":@"other"},@{@"category":@"other"},@{@"board":@"crypto"},probe(NO)];
 for(NSUInteger i=0;i<names.count;i++){
  NSMutableDictionary *bad=[valid[i] mutableCopy];bad[@"__unknown"]=@1;unsigned before=dispatches;
  NSDictionary *r=invoke(names[i],bad);check([names[i] stringByAppendingString:@" unknown rejected before handler"],[r[@"error"][@"code"] isEqual:@"invalid_arguments"] && dispatches==before);
  NSString *field=[valid[i] allKeys][0];bad=[valid[i] mutableCopy];bad[field]=NSNull.null;before=dispatches;r=invoke(names[i],bad);
  check([names[i] stringByAppendingString:@" null rejected before handler"],[r[@"error"][@"code"] isEqual:@"invalid_arguments"] && dispatches==before);
 }
 NSDictionary *r=invoke(@"objc_dump_ivars",valid[0]);NSArray *ivars=r[@"data"][@"ivars"];NSMutableDictionary *rows=[NSMutableDictionary new];for(NSDictionary *row in ivars)rows[row[@"name"]]=row;
 check(@"owned singleton real ObjC ivars and KVC rendered",[r[@"ok"] boolValue] && [r[@"data"][@"object"] isEqual:address] && [rows[@"_payload"][@"value"] isEqual:@"NSData(10) 4944482d5033300041ff"] && [rows[@"_counter"][@"value"] isEqual:@"30"] && ownedReads>=3);
 r=invoke(@"objc_dump_ivars",@{@"object":address,@"max_bytes":@4});ivars=r[@"data"][@"ivars"];BOOL clipped=NO;for(NSDictionary *row in ivars)if([row[@"name"] isEqual:@"_payload"])clipped=[row[@"value"] isEqual:@"NSData(10) 4944482d…"];
 check(@"owned live pointer accepted and byte cap clips value",[r[@"ok"] boolValue] && clipped);
 check(@"missing class returns operation error",[[invoke(@"objc_dump_ivars",@{@"class":@"__IDHNoSuchOwnedClass",@"shared":@YES}) objectForKey:@"ok"] isEqual:@NO]);
 check(@"low object address refused without memory read",![invoke(@"objc_dump_ivars",@{@"object":@"0x1",@"max_bytes":@16})[@"ok"] boolValue]);
 r=invoke(@"objc_export_data",valid[1]);NSString *path=r[@"data"][@"path"];NSData *bytes=[path isEqual:expectedDataPath]?[NSData dataWithContentsOfFile:path]:nil;
 check(@"owned NSData exported byte-for-byte to exact test directory",[r[@"ok"] boolValue] && [bytes isEqual:object->_payload] && [path.stringByDeletingLastPathComponent isEqual:expectedExportDirectory] && [r[@"data"][@"head_hex"] isEqual:@"4944482d5033300041ff"] && ownedDownloadMatches(r,expectedDataPath,object->_payload));
 r=invoke(@"objc_export_data",@{@"object":address,@"ivar":@"_label",@"name":@"../idh_phase30_owned_label_20261128"});NSString *labelPath=r[@"data"][@"path"];
 check(@"owned NSString exported UTF8 and path is last component only",[r[@"ok"] boolValue] && [labelPath isEqual:expectedLabelPath] && [labelPath.stringByDeletingLastPathComponent isEqual:expectedExportDirectory] && [labelPath.lastPathComponent isEqual:@"idh_phase30_owned_label_20261128.bin"] && [[NSData dataWithContentsOfFile:labelPath] isEqual:[object->_label dataUsingEncoding:NSUTF8StringEncoding]] && ownedDownloadMatches(r,expectedLabelPath,[object->_label dataUsingEncoding:NSUTF8StringEncoding]));
 check(@"scalar ivar export rejected",![invoke(@"objc_export_data",@{@"class":@"IDHOwnedHandlerInput",@"shared":@YES,@"ivar":@"_counter"})[@"ok"] boolValue]);
 check(@"missing owned ivar returns structured KVC error",![invoke(@"objc_export_data",@{@"class":@"IDHOwnedHandlerInput",@"shared":@YES,@"ivar":@"_doesNotExist"})[@"ok"] boolValue]);
 r=invoke(@"list_keychain_items",@{@"limit":@1});
 check(@"Keychain handler production enumerator caps synthetic records",[r[@"ok"] boolValue] && [r[@"data"][@"count"] isEqual:@1] && [r[@"data"][@"items"][0][@"dataB64"] isEqual:@"UDMwQQ=="] && [r[@"data"][@"items"][0][@"class"] isEqual:@"genp"] && keychainQueries==1);
 r=invoke(@"list_keychain_items",@{@"limit":@500});NSArray *items=r[@"data"][@"items"];
 check(@"Keychain data denial falls back to attributes without auth UI",[r[@"ok"] boolValue] && items.count==3 && !items[2][@"dataB64"] && [items[2][@"class"] isEqual:@"inet"] && queryPolicyValid && keychainQueries==10);
 r=invoke(@"list_keychain_items",@{@"limit":@YES});check(@"boolean limit rejected before synthetic Security query",[r[@"error"][@"code"] isEqual:@"invalid_arguments"] && keychainQueries==10);
 r=invoke(@"set_pause",@{@"paused":@1,@"category":@"other"});check(@"numeric pause flag rejected before capture mutation",[r[@"error"][@"code"] isEqual:@"invalid_arguments"] && ![store isPausedForCategory:DHCategoryOther]);
 r=invoke(@"set_pause",@{@"paused":@YES,@"category":@"other"});check(@"category pause uses real capture atomics",[r[@"ok"] boolValue] && [store isPausedForCategory:DHCategoryOther] && ![store isPausedForCategory:DHCategoryDigest]);
 NSUInteger n=store.snapshot.count;append(@"PAUSED",DHCategoryOther);check(@"paused category refuses new owned event",store.snapshot.count==n);
 r=invoke(@"set_pause",@{@"paused":@NO,@"category":@"other"});append(@"OWNED-OTHER",DHCategoryOther);append(@"OWNED-DIGEST",DHCategoryDigest);
 check(@"category resume admits event without changing other category",[r[@"ok"] boolValue] && ![store isPausedForCategory:DHCategoryOther] && store.snapshot.count==n+2);
 r=invoke(@"set_pause",@{@"paused":@YES});check(@"global pause actual store flag",[r[@"ok"] boolValue] && store.paused);
 invoke(@"set_pause",@{@"paused":@NO});check(@"global pause restored",!store.paused);
 NSData *logBefore=[NSData dataWithContentsOfFile:store.logFilePath],*journalBefore=[NSData dataWithContentsOfFile:store.journalFilePath];
 r=invoke(@"clear_events",@{@"category":@"other"});n=store.snapshot.count;
 check(@"category clear removes only owned other and preserves persisted bytes",[r[@"ok"] boolValue] && n==1 && [store countForCategory:DHCategoryDigest]==1 && [[NSData dataWithContentsOfFile:store.logFilePath] isEqual:logBefore] && [[NSData dataWithContentsOfFile:store.journalFilePath] isEqual:journalBefore]);
 r=invoke(@"clear_events",@{@"category":@"__bad__"});check(@"invalid category cannot clear anything",![r[@"ok"] boolValue] && store.snapshot.count==n);
 dh_noise_add_pattern_for_board(DHNoiseBoardCrypto,@"OWNED-NOISE-C");dh_noise_add_pattern_for_board(DHNoiseBoardSys,@"OWNED-NOISE-S");
 append(@"OWNED-NOISE-C",DHCategoryDigest);append(@"OWNED-NOISE-S",DHCategoryFile);
 check(@"real matcher routes both synthetic noise inputs",[store noiseCountForBoard:DHNoiseBoardCrypto]==1 && [store noiseCountForBoard:DHNoiseBoardSys]==1);
 r=invoke(@"clear_noise",@{@"board":@"__bad__"});check(@"invalid board rejected without clearing either noise bucket",[r[@"error"][@"code"] isEqual:@"invalid_arguments"] && [store noiseCountForBoard:DHNoiseBoardCrypto]==1 && [store noiseCountForBoard:DHNoiseBoardSys]==1);
 logBefore=[NSData dataWithContentsOfFile:store.logFilePath];r=invoke(@"clear_noise",@{@"board":@"crypto"});
 check(@"clear crypto noise preserves sys/main and disk",[r[@"ok"] boolValue] && [store noiseCountForBoard:DHNoiseBoardCrypto]==0 && [store noiseCountForBoard:DHNoiseBoardSys]==1 && store.snapshot.count==n && [[NSData dataWithContentsOfFile:store.logFilePath] isEqual:logBefore]);
 r=invoke(@"clear_noise",@{@"board":@"sys"});check(@"clear sys noise independent",[r[@"ok"] boolValue] && [store noiseCountForBoard:DHNoiseBoardSys]==0);
 NSDictionary *initial=dh_webkit_probe_snapshot();NSMutableDictionary *changes=probe(YES);r=invoke(@"set_webkit_probe",changes);
 check(@"WebKit public handler sets real bounded process task",[r[@"ok"] boolValue] && [r[@"data"][@"enabled"] boolValue] && [r[@"data"][@"allow"] isEqual:@[@"owned.invalid"]] && [r[@"data"][@"persisted"] isEqual:@NO]);
 NSDictionary *saved=dh_webkit_probe_snapshot();changes=probe(NO);changes[@"process_generation"]=NSUUID.UUID.UUIDString;
 r=invoke(@"set_webkit_probe",changes);check(@"stale generation cannot change WebKit task",![r[@"ok"] boolValue] && [dh_webkit_probe_snapshot() isEqual:saved]);
 changes=probe(YES);changes[@"allow"]=@[@"https://owned.invalid"];r=invoke(@"set_webkit_probe",changes);
 check(@"invalid hostname cannot change task",![r[@"ok"] boolValue] && [dh_webkit_probe_snapshot() isEqual:saved]);
 changes=probe(YES);NSMutableArray *maxRules=[NSMutableArray new];for(unsigned i=0;i<16;i++)[maxRules addObject:[NSString stringWithFormat:@"owned%u.invalid",i]];changes[@"allow"]=maxRules;r=invoke(@"set_webkit_probe",changes);
 check(@"WebKit real handler accepts exactly sixteen hostname rules",[r[@"ok"] boolValue] && [r[@"data"][@"allow"] count]==16);
 saved=dh_webkit_probe_snapshot();[maxRules addObject:@"owned16.invalid"];r=invoke(@"set_webkit_probe",changes);
 check(@"WebKit seventeenth rule rejected without partial mutation",![r[@"ok"] boolValue] && [dh_webkit_probe_snapshot() isEqual:saved]);
 changes=probe(NO);changes[@"allow"]=@[];r=invoke(@"set_webkit_probe",changes);check(@"WebKit initial task exactly restored",[r[@"ok"] boolValue] && [dh_webkit_probe_snapshot() isEqual:initial]);
 // Delete only the two exact test-owned exports after matching their bytes.
 NSData *dataBeforeDelete=[path isEqual:expectedDataPath]?[NSData dataWithContentsOfFile:path]:nil,*labelBeforeDelete=[labelPath isEqual:expectedLabelPath]?[NSData dataWithContentsOfFile:labelPath]:nil;
 BOOL exactData=[path isEqual:expectedDataPath] && [dataBeforeDelete isEqual:object->_payload];
 BOOL exactLabel=[labelPath isEqual:expectedLabelPath] && [labelBeforeDelete isEqual:[object->_label dataUsingEncoding:NSUTF8StringEncoding]];
 check(@"cleanup refuses non-owned paths or changed export contents",exactData && exactLabel);
 BOOL removed=exactData && exactLabel && [NSFileManager.defaultManager removeItemAtPath:path error:NULL] && [NSFileManager.defaultManager removeItemAtPath:labelPath error:NULL];
 [IDHOwnedHandlerInput cleanupFixture];check(@"owned payload cleanup and exact exports removed",removed && !object->_payload && !object->_label && !object->_counter);
 BOOL pass=YES;for(NSDictionary *c in checks)if(![c[@"pass"] boolValue])pass=NO;
 NSDictionary *report=@{@"checks":checks,@"calls":calls,@"pass":@(pass),@"euid":@(geteuid()),@"dispatches":@(dispatches),@"ownedMemoryReads":@(ownedReads),@"syntheticSecurityQueries":@(keychainQueries),@"exportPreflight":@{@"directory":expectedExportDirectory,@"dataPath":expectedDataPath,@"labelPath":expectedLabelPath,@"dataAbsentBefore":@(dataAbsent),@"labelAbsentBefore":@(labelAbsent),@"dataMatchedBeforeDelete":@(exactData),@"labelMatchedBeforeDelete":@(exactLabel),@"dataB64BeforeDelete":[dataBeforeDelete base64EncodedStringWithOptions:0]?:@"",@"labelB64BeforeDelete":[labelBeforeDelete base64EncodedStringWithOptions:0]?:@""},@"realKeychainAccessed":@NO,@"physicalExecution":@"NOT_RUN",@"source":@"exact production selected branches, execute/schema, handlers and documented test-only leaf seams"};
 NSData *json=[NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingSortedKeys error:NULL];fwrite(json.bytes,1,json.length,stdout);putchar(10);return pass?0:1;
}}
'''
source = out / "fixture.m"
binary = out / "fixture"
source.write_text(fixture)
command = ["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Wall", "-Wextra", "-Wno-incompatible-pointer-types",
           "-DDH_DEVICE_SESSIONS=0", "-I" + str(root / "src/core"), "-I" + str(root / "src/server"),
           "-framework", "Foundation", "-framework", "Security", str(source),
           str(root / "src/core/dh_health.c"), str(root / "src/core/dh_capture.c"), str(root / "src/core/dh_noise.m"), "-o", str(binary)]
rows = []
for label, command in [("compile", command), ("run", [str(binary), str(out / "state")])]:
    p = subprocess.run(command, text=True, capture_output=True, timeout=60, env={**os.environ, "DH_LOG_DIR": str(out / "state/Documents")})
    row = {"label": label, "command": command, "exit": p.returncode, "stdout": p.stdout, "stderr": p.stderr}
    rows.append(row)
    (out / "COMMANDS.json").write_text(json.dumps(rows, ensure_ascii=False, indent=2))
    if label == "run" and p.stdout:
        try:
            report = json.loads(p.stdout)
            (out / "RESULT.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
            print(json.dumps({"exit": p.returncode, "checkCount": len(report["checks"]), "failedChecks": [c for c in report["checks"] if not c["pass"]], "callCount": len(report["calls"]), "stdoutStored": str(out / "COMMANDS.json"), "realKeychainAccessed": False}))
        except json.JSONDecodeError:
            print(json.dumps(row, ensure_ascii=False))
    else:
        print(json.dumps(row, ensure_ascii=False))
    if p.returncode:
        break
(out / "HASHES.json").write_text(json.dumps({str(p.relative_to(out)): {"sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "bytes": p.stat().st_size} for p in out.rglob("*") if p.is_file() and p.name != "HASHES.json"}, indent=2))
raise SystemExit(rows[-1]["exit"])
