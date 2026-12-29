// Exact production export handler + DHLogStore. Only sandbox discovery and
// unrelated capture/unwind adapters are isolated; Foundation/POSIX I/O is real.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>
#import "../src/session/idh_capability_result.h"

static NSString *fixtureDocuments, *fixtureSupport;
static NSString *fixtureHomeDirectory(void) {
    return [fixtureDocuments stringByDeletingLastPathComponent];
}
static NSArray<NSString *> *fixtureSearchPaths(NSSearchPathDirectory directory,
                                              NSSearchPathDomainMask domains, BOOL expand) {
    (void)domains; (void)expand;
    NSString *path = directory == NSDocumentDirectory ? fixtureDocuments
        : directory == NSApplicationSupportDirectory ? fixtureSupport : nil;
    return path.length ? @[path] : @[];
}
static NSString *fixtureBundleIdentifier(id self, SEL command) {
    (void)self; (void)command; return @"com.fixture.owned-export";
}
#define NSSearchPathForDirectoriesInDomains fixtureSearchPaths
#define NSHomeDirectory fixtureHomeDirectory
#import "../src/core/log_store.m"
#import "../src/core/dh_files.m"
static id dh_objc_handle_resolve(NSString *hid, NSString **errOut) {
    (void)hid;
    if (errOut) *errOut = @"handle not retained in fixture";
    return nil;
}
static Class dh_objc_validate_live_object(uint64_t addr, uint64_t *isaOut) {
    if (!addr) return Nil;
    id obj = (__bridge id)(void *)(uintptr_t)addr;
    Class cls = object_getClass(obj);
    if (isaOut) *isaOut = (uint64_t)(uintptr_t)(__bridge void *)cls;
    return cls;
}
#include "objc_export_production.inc.m"
#undef NSSearchPathForDirectoriesInDomains
#undef NSHomeDirectory

void DHStampEvent(DHLogEntry *entry) { (void)entry; }
int dh_capture_ready(void) { return 1; }
int dh_capture_cat_paused(int category) { (void)category; return 0; }
void dh_capture_set_cat_paused(int category, int paused) { (void)category; (void)paused; }
BOOL dh_noise_enabled_for_board(DHNoiseBoard board) { (void)board; return NO; }
BOOL dh_noise_matches_for_board(DHNoiseBoard board, NSString *text) { (void)board; (void)text; return NO; }
DHNoiseBoard dh_noise_board_for_category(NSInteger category) {
    return category == DHCategoryFile || category == DHCategorySystem ? DHNoiseBoardSys : DHNoiseBoardCrypto;
}
const char *dh_log_category_name(NSInteger category) {
    static const char *names[] = {"digest", "hmac", "sym", "asym", "file", "sys", "net", "keychain", "other"};
    return names[category];
}
const char *dh_cpu_arch(void) { return "fixture"; }
void dh_unwind_current(DHRawStack *stack) { memset(stack, 0, sizeof(*stack)); }
NSString *DHEncodeRawStack(const DHRawStack *stack) { (void)stack; return @""; }

@interface IDHExportPathOwnedProbe : NSObject {
@public
    NSData *_v23Data;
    NSString *_v23Text;
    NSData *_largeData;
    NSData *_emptyData;
}
@end
@implementation IDHExportPathOwnedProbe
@end

static NSDictionary *snapshot(NSString *directory) {
    NSMutableDictionary *result = [NSMutableDictionary dictionary];
    if (!directory.length) return result;
    for (NSString *name in @[@"decrypt_helper.log", @"decrypt_helper.journal", @".dh_clear_marks.plist"])
        result[name] = DHHexFromData([NSData dataWithContentsOfFile:[directory stringByAppendingPathComponent:name]]) ?: @"MISSING";
    return result;
}

static NSDictionary *callExport(IDHExportPathOwnedProbe *probe, NSString *ivar, NSString *name) {
    NSMutableDictionary *args = [@{@"object":[NSString stringWithFormat:@"%p", (__bridge void *)probe], @"ivar":ivar} mutableCopy];
    if (name) args[@"name"] = name;
    NSDictionary *result = tool_objc_export_data(args);
    NSMutableDictionary *receipt = [@{@"request":args, @"result":result} mutableCopy];
    NSString *relative = result[@"data"][@"relativePath"];
    if (relative) {
        NSError *error = nil;
        NSString *resolved = dh_files_resolve_file(relative, &error);
        NSData *download = resolved ? [NSData dataWithContentsOfFile:resolved] : nil;
        receipt[@"fileResource"] = @{@"resolved":resolved ?: @"", @"bytes":@(download.length),
            @"hex":download ? DHHexFromData(download) : @"", @"error":error.localizedDescription ?: @""};
    }
    return receipt;
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc != 4 || geteuid() == 0) return 64;
        NSString *operation = @(argv[1]);
        fixtureDocuments = @(argv[2]); fixtureSupport = @(argv[3]);
        method_setImplementation(class_getInstanceMethod(NSBundle.class, @selector(bundleIdentifier)), (IMP)fixtureBundleIdentifier);
        DHLogStore *store = DHLogStore.shared;
        [store flush];
        NSDictionary *initialPipeline = store.pipelineStats;
        NSString *selected = initialPipeline[@"persistence"][@"directory"];
        NSString *generation = DHProcessGeneration();
        NSString *exportDirectory = [[selected stringByAppendingPathComponent:@"exports"] stringByAppendingPathComponent:generation];
        NSDictionary *before = snapshot(selected);
        IDHExportPathOwnedProbe *probe = [IDHExportPathOwnedProbe new];
        probe->_v23Data = [@"IDH_V23_OWNED_DATA_20261128\n" dataUsingEncoding:NSUTF8StringEncoding];
        probe->_v23Text = @"owned UTF-8: \u6d4b\u8bd5\n";
        unsigned char large[96]; for (unsigned i = 0; i < sizeof(large); i++) large[i] = (unsigned char)i;
        probe->_largeData = [NSData dataWithBytes:large length:sizeof(large)];
        probe->_emptyData = [NSData data];
        NSData *inputBefore = [probe->_v23Data copy];
        NSFileManager *fm = NSFileManager.defaultManager;
        NSString *preservedDirectory = nil;
        if ([operation isEqual:@"selected-missing"] || [operation isEqual:@"selected-file"]) {
            preservedDirectory = [selected stringByAppendingString:@".preserved"];
            if (rename(selected.fileSystemRepresentation, preservedDirectory.fileSystemRepresentation)) return 65;
            if ([operation isEqual:@"selected-file"] && ![@"owned non-directory" writeToFile:selected atomically:YES encoding:NSUTF8StringEncoding error:NULL]) return 65;
        } else if ([operation isEqual:@"selected-readonly"]) {
            if (chmod(selected.fileSystemRepresentation, 0555)) return 65;
        } else if ([operation isEqual:@"exports-blocked"]) {
            if (![@"owned blocker" writeToFile:[selected stringByAppendingPathComponent:@"exports"] atomically:YES encoding:NSUTF8StringEncoding error:NULL]) return 65;
        } else if ([operation isEqual:@"symlink-directory"]) {
            if (symlink(fixtureSupport.fileSystemRepresentation, [selected stringByAppendingPathComponent:@"exports"].fileSystemRepresentation)) return 65;
        } else if ([operation isEqual:@"generation-blocked"] || [operation isEqual:@"generation-symlink"]) {
            if (![fm createDirectoryAtPath:[selected stringByAppendingPathComponent:@"exports"] withIntermediateDirectories:NO attributes:nil error:NULL]) return 65;
            if ([operation isEqual:@"generation-blocked"]) {
                if (![@"owned blocker" writeToFile:exportDirectory atomically:YES encoding:NSUTF8StringEncoding error:NULL]) return 65;
            } else if (symlink(fixtureSupport.fileSystemRepresentation, exportDirectory.fileSystemRepresentation)) return 65;
        } else if ([operation isEqual:@"collision"] || [operation isEqual:@"symlink-file"]) {
            if (![fm createDirectoryAtPath:exportDirectory withIntermediateDirectories:YES attributes:nil error:NULL]) return 65;
            NSString *collision = [exportDirectory stringByAppendingPathComponent:@"owned_28.bin"];
            if ([operation isEqual:@"collision"]) {
                if (![@"EXISTING-OWNED-FILE" writeToFile:collision atomically:YES encoding:NSUTF8StringEncoding error:NULL]) return 65;
            } else if (symlink([selected stringByAppendingPathComponent:@"decrypt_helper.log"].fileSystemRepresentation, collision.fileSystemRepresentation)) return 65;
        }
        NSMutableArray *calls = [NSMutableArray array];
        [calls addObject:callExport(probe, @"_v23Data", @"owned_28.bin")];
        if ([operation isEqual:@"multiple"]) {
            for (NSString *name in @[@"owned_28.bin", @"../../decrypt_helper.log", @"marker", @"..", @"/", @"\u6d4b\u8bd5.bin",
                                     [@"nul" stringByAppendingFormat:@"%C", (unichar)0]])
                [calls addObject:callExport(probe, @"_v23Data", name)];
            [calls addObject:callExport(probe, @"_v23Data", nil)];
            [calls addObject:callExport(probe, @"_v23Text", @"text.txt")];
            [calls addObject:callExport(probe, @"_largeData", @"large.bin")];
            [calls addObject:callExport(probe, @"_emptyData", @"empty.bin")];
            // Concurrent publication with one name must produce one complete winner.
            NSLock *lock = [NSLock new];
            dispatch_apply(8, dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^(size_t i) {
                (void)i;
                NSDictionary *call = callExport(probe, @"_v23Data", @"race.bin");
                [lock lock]; [calls addObject:call]; [lock unlock];
            });
        }
        NSDictionary *after = snapshot(preservedDirectory ?: selected);
        NSMutableArray *exportFiles = [NSMutableArray array];
        NSDirectoryEnumerator *enumerator = [fm enumeratorAtPath:exportDirectory];
        for (NSString *name in enumerator) [exportFiles addObject:name];
        NSDictionary *output = @{@"euid":@(geteuid()), @"operation":operation, @"generation":generation,
            @"pipeline":initialPipeline, @"calls":calls, @"before":before, @"after":after,
            @"selectedStillExists":@([fm fileExistsAtPath:selected]),
            @"inputUnchanged":@([inputBefore isEqual:probe->_v23Data]),
            @"inputHex":DHHexFromData(probe->_v23Data), @"exportFiles":exportFiles,
            @"collisionHex":DHHexFromData([NSData dataWithContentsOfFile:[exportDirectory stringByAppendingPathComponent:@"owned_28.bin"]]) ?: @"",
            @"pipelineAfter":store.pipelineStats};
        NSData *json = [NSJSONSerialization dataWithJSONObject:output options:NSJSONWritingSortedKeys error:NULL];
        if (!json) return 66;
        fwrite(json.bytes, 1, json.length, stdout); fputc('\n', stdout);
    }
    return 0;
}
