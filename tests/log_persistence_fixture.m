// Real DHLogStore/Foundation I/O. Only discovery and unrelated capture adapters
// are isolated; permissions, descriptors, serialization, rotation and reload are real.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <unistd.h>
#include <sys/stat.h>

static NSString *fixtureDocuments, *fixtureSupport, *fixtureBundle;
static NSArray<NSString *> *fixtureSearchPaths(NSSearchPathDirectory directory,
                                               NSSearchPathDomainMask domains, BOOL expand) {
    (void)domains; (void)expand;
    if (directory == NSDocumentDirectory) return fixtureDocuments.length ? @[fixtureDocuments] : @[];
    if (directory == NSApplicationSupportDirectory) return fixtureSupport.length ? @[fixtureSupport] : @[];
    return @[];
}
static NSString *fixtureBundleIdentifier(id self, SEL command) {
    (void)self; (void)command; return fixtureBundle;
}
#define NSSearchPathForDirectoriesInDomains fixtureSearchPaths
#import "../src/core/log_store.m"
#undef NSSearchPathForDirectoriesInDomains

void DHStampEvent(DHLogEntry *entry) { (void)entry; }
int dh_capture_ready(void) { return 1; }
static int pausedCategories[9];
int dh_capture_cat_paused(int category) { return pausedCategories[category]; }
void dh_capture_set_cat_paused(int category, int paused) { pausedCategories[category] = paused; }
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
#if DH_DEVICE_SESSIONS
void dh_session_record(DHLogEntry *entry, BOOL replacement) { (void)entry; (void)replacement; }
#endif

static void appendEntry(DHLogStore *store, NSString *label, DHCategory category, NSUInteger blobBytes) {
    DHLogEntry *entry = [DHLogEntry new];
    entry.category = category; entry.algorithm = label; entry.operation = @"fixture";
    entry.timestamp = @"fixture"; entry.callStack = @"";
    if (blobBytes) { entry.input = [NSMutableData dataWithLength:blobBytes]; entry.output = entry.input; }
    [store append:entry]; [store flush];
}

int main(int argc, const char *argv[]) {
    @autoreleasepool {
        if (argc != 5) return 64;
        NSString *operation = @(argv[1]);
        fixtureDocuments = @(argv[2]); fixtureSupport = @(argv[3]); fixtureBundle = @(argv[4]);
        Method method = class_getInstanceMethod(NSBundle.class, @selector(bundleIdentifier));
        method_setImplementation(method, (IMP)fixtureBundleIdentifier);
        DHLogStore *store = [DHLogStore new];
        [store flush];
        NSUInteger before = store.snapshot.count;
        if ([operation isEqual:@"append"] || [operation isEqual:@"clear"] || [operation isEqual:@"fault-log"] || [operation isEqual:@"fault-journal"] || [operation isEqual:@"recover-log"]) {
            appendEntry(store, @"first", DHCategoryDigest, 0);
            if ([operation isEqual:@"clear"]) {
                appendEntry(store, @"surviving", DHCategoryHMAC, 0);
                [store clearCategory:DHCategoryDigest];
            }
            if ([operation hasPrefix:@"fault-"] || [operation isEqual:@"recover-log"]) {
                NSString *key = [operation isEqual:@"fault-journal"] ? @"_journalFH" : @"_logFH";
                NSFileHandle *handle = [store valueForKey:key];
                if (!handle || close(handle.fileDescriptor) != 0) return 65;
                appendEntry(store, @"bad-descriptor", DHCategoryDigest, 0);
                if ([operation isEqual:@"recover-log"]) appendEntry(store, @"recovered", DHCategoryDigest, 0);
            }
        } else if ([operation isEqual:@"limits"]) {
            [store setMaxPerCategory:3]; [store setMaxLogFileBytes:400];
            for (int i = 0; i < 9; i++) appendEntry(store, [NSString stringWithFormat:@"limit-%d", i], DHCategoryDigest, 256);
        } else if ([operation isEqual:@"journal-rotation"]) {
            [store setMaxPerCategory:3]; [store setMaxLogFileBytes:1024 * 1024];
            for (int i = 0; i < 105; i++) appendEntry(store, [NSString stringWithFormat:@"journal-%d", i], DHCategoryDigest, 64 * 1024);
        } else if (![operation isEqual:@"read"]) return 64;
        [store flush];
        NSMutableArray *entries = [NSMutableArray array];
        for (DHLogEntry *entry in store.snapshot)
            [entries addObject:@{@"seq":@(entry.seq), @"algorithm":entry.algorithm, @"category":@(entry.category), @"restored":@(entry.restoredFromJournal)}];
        NSFileManager *fm = NSFileManager.defaultManager;
        NSDictionary *result = @{
            @"euid":@(geteuid()), @"operation":operation, @"logPath":store.logFilePath,
            @"journalPath":store.journalFilePath, @"before":@(before), @"entries":entries,
            @"logBytes":@([store totalLogBytes]),
            @"marksExists":@([fm fileExistsAtPath:[store.logFilePath.stringByDeletingLastPathComponent stringByAppendingPathComponent:@".dh_clear_marks.plist"]]),
            @"stickyFailed":@(dh_health_persist_failed()), @"summary":@(dh_health_summary()),
            @"pipeline":store.pipelineStats, @"diagnostics":@(dh_diag_dump(DH_DIAG_GENERAL))
        };
        NSError *error = nil;
        NSData *json = [NSJSONSerialization dataWithJSONObject:result options:NSJSONWritingSortedKeys error:&error];
        if (!json) { fprintf(stderr, "%s\n", error.description.UTF8String); return 66; }
        fwrite(json.bytes, 1, json.length, stdout); fputc('\n', stdout);
    }
    return 0;
}
