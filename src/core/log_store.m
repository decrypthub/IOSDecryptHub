// log_store.m
#import "log_store.h"
#import "dh_health.h"
#import "dh_capture.h"
#import "dh_capability.h"
#import "dh_noise.h"
#import "dh_log_json.h"
#import "dh_event.h"
#import "dh_session_agent.h"
#import "dh_unwind.h"
#include "dh_call_context.h"
#import <sys/sysctl.h>
#import <sys/time.h>
#import <stdatomic.h>
#import <mach/mach.h>
#import <pthread.h>
#import <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#import <CommonCrypto/CommonDigest.h>

@implementation DHLogEntry
@end

@interface DHLogStore () {
    NSMutableArray<DHLogEntry *> *_buckets[DHCategoryOther + 1];   // 每类独立环形缓冲, 互不挤占
    NSMutableArray<DHLogEntry *> *_noiseBuckets[DHNoiseBoardCount];  // 各板块独立噪声桶
    NSUInteger                    _noiseCount[DHNoiseBoardCount];
    dispatch_queue_t              _queue;       // 写入串行队列
    NSUInteger                    _categoryCounts[DHCategoryOther + 1];
    uint64_t                      _seqCounter;
    NSString                     *_filePath;
    NSString                     *_journalPath; // 结构化事件日志 (JSONL, 供重启回载)
    NSString                     *_clearMarksPath;
    NSFileHandle                 *_logFH;       // 常开 append 句柄 (避免每条 open/close); 仅 _queue 内访问
    NSFileHandle                 *_journalFH;
    unsigned long long            _logBytes;    // 当前段已写字节 (用于滚动判断); 仅 _queue 内访问
    _Atomic unsigned long long    _journalBytes;
    _Atomic unsigned long long    _restoredEvents;
    unsigned long long            _journalMaxBytes;
    NSUInteger                    _maxPerCategory;   // 仅 _queue 内写, append 内读
    unsigned long long            _maxLogFileBytes;  // 仅 _queue 内写, _persist 内读
    _Atomic int64_t               _pendingEvents;    // 已派发但尚未处理的日志条数
    _Atomic uint64_t              _droppedEvents;    // 因积压主动丢弃的总条数
    _Atomic uint64_t              _sequenceExhaustedDrops;
    _Atomic uint64_t              _droppedByCategory[DHCategoryOther + 1];
    NSMutableData                *_writeBuf;         // 落盘批量缓冲 (仅 _queue 内访问)
    NSMutableData                *_journalBuf;
    NSMutableDictionary<NSNumber *, NSNumber *> *_clearMarks;  // 分类清除标记: 回载时丢弃旧于标记的事件
    BOOL                          _flushScheduled;   // 仅 _queue 内访问
    NSString                     *_persistenceDirectory, *_preferredDirectory, *_pathSource, *_selectionReason;
    NSDictionary                 *_preferredFailures, *_fallbackFailures;
    NSMutableDictionary          *_persistenceSurfaces; // mutations confined to _queue after init
    BOOL                          _historyPresent;
}
@end

@implementation DHLogStore

static const NSUInteger kMaxBlobLogged    = 64 * 1024;     // 单段 blob 落盘上限 64KB
static const int        kMaxRotatedBackups = 3;            // 滚动归档最多保留 .1/.2/.3 (总占用 ≤ 单文件上限 ×4)
static const NSUInteger kDefaultMaxPerCategory = 2000;     // 每类内存保留默认值
static const unsigned long long kDefaultMaxLogFileBytes = 50ULL * 1024 * 1024;  // 单文件默认 50MB
// 事件管线背压: 高价值事件(加解密/网络/Keychain)到 hard 才丢; 系统/文件类低价值事件到 soft 就开始丢。
// 丢弃只计数、不阻塞宿主线程, 指标在 /api/stats.pipeline 与 get_stats.pipeline 暴露。
static const int64_t  kSoftPendingLimit  = 1024;
static const int64_t  kHardPendingLimit  = 4096;
static const NSUInteger kFlushBufferBytes = 64 * 1024;     // 落盘批量阈值
static const int64_t  kFlushIntervalMs   = 150;             // 最长 150ms 落盘一次, 兼顾崩溃取证
// 结构化事件日志: 8MB/段、2 个备份。事件回载有界; 序号高水位独立扫描所有保留段。
static const unsigned long long kDefaultJournalMaxBytes = 8ULL * 1024 * 1024;
static const int          kJournalRotatedBackups = 2;
static const NSUInteger   kJournalTailBytes       = 512 * 1024;   // 只回载最近约 1~2 百条, 保证启动不卡
static const NSUInteger   kJournalRestoreMaxEvents = 1000;
static const NSUInteger   kJournalMaxDetailBytes  = 8 * 1024;
static const NSUInteger   kJournalMaxStackBytes   = 16 * 1024;
static char               kLogQueueKey;

static NSArray<NSString *> *dh_persist_names(void) {
    return @[@"log", @"journal", @"clearMarks"];
}

static NSString *dh_persist_path(NSString *directory, NSString *surface) {
    if (!directory.length || !directory.isAbsolutePath) return @""; // Never turn failed discovery into a cwd-relative write.
    NSString *name = [surface isEqual:@"log"] ? @"decrypt_helper.log"
                   : [surface isEqual:@"journal"] ? @"decrypt_helper.journal" : @".dh_clear_marks.plist";
    return [directory stringByAppendingPathComponent:name];
}

static NSError *dh_persist_posix(int code, NSString *path) {
    return [NSError errorWithDomain:NSPOSIXErrorDomain code:code
                          userInfo:@{NSFilePathErrorKey:path ?: @""}];
}

static NSDictionary *dh_persist_error(NSString *stage, NSString *path, NSError *error) {
    if (!error) error = [NSError errorWithDomain:@"DHLogStoreError" code:-1
                                      userInfo:@{NSLocalizedDescriptionKey:@"I/O failed without an NSError"}];
    NSError *underlying = error;
    int posix = 0;
    for (int i = 0; underlying && i < 8; i++) {
        if ([underlying.domain isEqual:NSPOSIXErrorDomain]) { posix = (int)underlying.code; break; }
        id next = underlying.userInfo[NSUnderlyingErrorKey];
        underlying = [next isKindOfClass:NSError.class] ? next : nil;
    }
    return @{@"stage":stage, @"path":path ?: @"", @"domain":error.domain,
             @"code":@(error.code), @"posixCode":@(posix), @"description":error.localizedDescription ?: @""};
}

// Invalid identifiers use a deterministic, collision-resistant single component.
// Valid bundle identifiers keep their familiar spelling; no path separators escape IDH/.
static NSString *dh_persist_bundle_component(void) {
    NSString *bundle = NSBundle.mainBundle.bundleIdentifier;
    if (!bundle.length) bundle = [@"process-" stringByAppendingString:NSProcessInfo.processInfo.processName ?: @"unknown"];
    NSCharacterSet *safe = [NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
    if (bundle.length <= 180 && ![bundle isEqual:@"."] && ![bundle isEqual:@".."] &&
        [bundle rangeOfCharacterFromSet:safe.invertedSet].location == NSNotFound) return bundle;
    NSData *data = [bundle dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(data.bytes, (CC_LONG)data.length, digest);
    NSMutableString *name = [NSMutableString stringWithString:@"bundle-"];
    for (NSUInteger i = 0; i < sizeof(digest); i++) [name appendFormat:@"%02x", digest[i]];
    return name;
}

// Even unreadable/unknown historical objects block fallback. Do not substitute an
// empty directory for records we cannot safely inspect; include rotated segments.
static BOOL dh_persist_has_history(NSString *directory) {
    if (!directory.length) return NO;
    for (NSString *surface in dh_persist_names()) {
        int segments = [surface isEqual:@"log"] ? kMaxRotatedBackups : [surface isEqual:@"journal"] ? kJournalRotatedBackups : 0;
        NSString *base = dh_persist_path(directory, surface);
        for (int i = 0; i <= segments; i++) {
            NSString *path = i ? [base stringByAppendingFormat:@".%d", i] : base;
            struct stat st;
            if (lstat(path.fileSystemRepresentation, &st) == 0) {
                if (!S_ISREG(st.st_mode) || st.st_size > 0) return YES;
            } else {
                int code = errno; // capture before any Foundation operation
                if (code != ENOENT && code != ENOTDIR) return YES;
            }
        }
    }
    return NO;
}

// Probe using this process, not access()/ownership guesses or root test-w.
// Open the real three names without truncation, and test atomic directory writes
// (clear marks and rotation require a writable directory, not just existing fds).
static NSDictionary *dh_persist_probe(NSString *directory) {
    NSMutableDictionary *failures = [NSMutableDictionary dictionary];
    NSError *error = nil;
    if (!directory.length || ![directory isAbsolutePath] ||
        ![NSFileManager.defaultManager createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:&error]) {
        if (!error) error = dh_persist_posix(EINVAL, directory);
        for (NSString *surface in dh_persist_names())
            failures[surface] = dh_persist_error(@"directory.create", dh_persist_path(directory, surface), error);
        return failures;
    }
    for (NSString *surface in dh_persist_names()) {
        NSString *path = dh_persist_path(directory, surface);
        int fd = open(path.fileSystemRepresentation, O_WRONLY | O_APPEND | O_CREAT | O_CLOEXEC | O_NONBLOCK, 0600);
        if (fd < 0) {
            int code = errno;
            failures[surface] = dh_persist_error(@"file.open", path, dh_persist_posix(code, path));
            continue;
        }
        struct stat st;
        int result = fstat(fd, &st), code = result ? errno : 0;
        if (result || !S_ISREG(st.st_mode))
            failures[surface] = dh_persist_error(@"file.type", path, dh_persist_posix(result ? code : EINVAL, path));
        if (close(fd) != 0 && !failures[surface]) {
            code = errno;
            failures[surface] = dh_persist_error(@"file.close", path, dh_persist_posix(code, path));
        }
    }
    NSString *probe = [directory stringByAppendingPathComponent:[@".idh-write-probe-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    error = nil;
    BOOL wrote = [[NSData dataWithBytes:"IDH" length:3] writeToFile:probe options:NSDataWritingAtomic error:&error];
    if (!wrote) {
        for (NSString *surface in dh_persist_names()) if (!failures[surface])
            failures[surface] = dh_persist_error(@"directory.atomic-write", probe, error);
    } else if (![NSFileManager.defaultManager removeItemAtPath:probe error:&error]) {
        for (NSString *surface in dh_persist_names()) if (!failures[surface])
            failures[surface] = dh_persist_error(@"directory.probe-remove", probe, error);
    }
    return failures;
}

// ---- 结构化事件日志 (JSONL) 的序列化/反序列化 ----
// 只记录非噪点事件; blob 与长文本有上限, 保证单行有界、回载快。完整文本仍在 decrypt_helper.log。
static NSData *dh_journal_bounded(NSData *data, NSUInteger maxBytes) {
    if (!data.length) return nil;
    return data.length > maxBytes ? [data subdataWithRange:NSMakeRange(0, maxBytes)] : data;
}

static NSString *dh_journal_bounded_string(NSString *s, NSUInteger maxBytes) {
    if (!s.length) return nil;
    NSData *d = [s dataUsingEncoding:NSUTF8StringEncoding];
    if (!d || d.length <= maxBytes) return s;
    NSUInteger n = maxBytes;
    while (n > 0) {
        NSString *cut = [[NSString alloc] initWithData:[d subdataWithRange:NSMakeRange(0, n)]
                                              encoding:NSUTF8StringEncoding];
        if (cut) return cut;
        n--;
    }
    return @"";
}

static NSData *dh_journal_line(DHLogEntry *e) {
    NSMutableDictionary *m = [NSMutableDictionary dictionary];
    m[@"s"] = @(e.seq);
    m[@"c"] = @(e.category);
    if (e.timestamp.length) m[@"t"] = e.timestamp;
    m[@"m"] = @(e.timestampMs);
    m[@"h"] = @(e.threadId);
    if (e.eventContext) m[@"ec"] = e.eventContext;
    if (e.eventPayload) {
        NSData *encoded = [NSJSONSerialization dataWithJSONObject:e.eventPayload options:0 error:nil];
        m[@"ep"] = encoded.length <= 64 * 1024 ? e.eventPayload
            : @{@"omitted": @YES, @"reason": @"journal-payload-budget", @"originalBytes": @(encoded.length)};
    }
    if (e.algorithm.length) m[@"a"] = e.algorithm;
    if (e.operation.length) m[@"o"] = e.operation;
    NSData *key    = dh_journal_bounded(e.key,    kMaxBlobLogged);
    NSData *iv     = dh_journal_bounded(e.iv,     kMaxBlobLogged);
    NSData *input  = dh_journal_bounded(e.input,  kMaxBlobLogged);
    NSData *output = dh_journal_bounded(e.output, kMaxBlobLogged);
    if (key.length)    { m[@"k"] = DHHexFromData(key);    m[@"kl"] = @(e.key.length); }
    if (iv.length)     { m[@"v"] = DHHexFromData(iv);     m[@"vl"] = @(e.iv.length); }
    if (input.length)  { m[@"i"] = DHHexFromData(input);  m[@"il"] = @(e.input.length); }
    if (output.length) { m[@"p"] = DHHexFromData(output); m[@"ol"] = @(e.output.length); }
    if (e.publicKeyInfo.length) m[@"pk"] = dh_journal_bounded_string(e.publicKeyInfo, 2048);
    if (e.detail.length)        m[@"d"]  = dh_journal_bounded_string(e.detail, kJournalMaxDetailBytes);
    if (e.callStack.length)     m[@"l"]  = dh_journal_bounded_string(e.callStack, kJournalMaxStackBytes);
    NSData *json = [NSJSONSerialization dataWithJSONObject:m options:0 error:nil];
    if (!json) return nil;
    NSMutableData *out = [NSMutableData dataWithData:json];
    [out appendBytes:"\n" length:1];
    return out;
}

static BOOL dh_journal_sequence(id row, uint64_t *value) {
    if (![row isKindOfClass:NSDictionary.class]) return NO;
    id number = row[@"s"];
    if (![number isKindOfClass:NSNumber.class] ||
        CFGetTypeID((__bridge CFTypeRef)number) == CFBooleanGetTypeID()) return NO;
    uint64_t seq = [number unsignedLongLongValue];
    // Reject negative/fractional/overflowed values, including the wrap sentinel.
    if (seq == 0 || seq == UINT64_MAX || [number compare:@(seq)] != NSOrderedSame) return NO;
    if (value) *value = seq;
    return YES;
}

static DHLogEntry *dh_entry_from_journal(NSDictionary *m) {
    uint64_t seq = 0;
    if (!dh_journal_sequence(m, &seq)) return nil;
    if (![m isKindOfClass:[NSDictionary class]]) return nil;
    DHLogEntry *e = [DHLogEntry new];
    e.restoredFromJournal = YES;
    e.eventContext = [m[@"ec"] isKindOfClass:NSDictionary.class] ? m[@"ec"] : nil;
    e.eventPayload = [m[@"ep"] isKindOfClass:NSDictionary.class] ? m[@"ep"] : nil;
    e.seq = seq;
    NSInteger c = [m[@"c"] isKindOfClass:[NSNumber class]] ? [m[@"c"] integerValue] : DHCategoryOther;
    if (c < 0 || c > DHCategoryOther) c = DHCategoryOther;
    e.category = (DHCategory)c;
    e.timestamp = [m[@"t"] isKindOfClass:[NSString class]] ? m[@"t"] : @"";
    e.timestampMs = [m[@"m"] isKindOfClass:[NSNumber class]] ? [m[@"m"] unsignedLongLongValue] : 0;
    e.threadId = [m[@"h"] isKindOfClass:[NSNumber class]] ? [m[@"h"] unsignedLongLongValue] : 0;
    e.algorithm = [m[@"a"] isKindOfClass:[NSString class]] ? m[@"a"] : @"";
    e.operation = [m[@"o"] isKindOfClass:[NSString class]] ? m[@"o"] : @"";
    NSString *keyHex    = [m[@"k"] isKindOfClass:[NSString class]] ? m[@"k"] : nil;
    NSString *ivHex     = [m[@"v"] isKindOfClass:[NSString class]] ? m[@"v"] : nil;
    NSString *inputHex  = [m[@"i"] isKindOfClass:[NSString class]] ? m[@"i"] : nil;
    NSString *outputHex = [m[@"p"] isKindOfClass:[NSString class]] ? m[@"p"] : nil;
    if (keyHex.length)    e.key    = DHDataFromHex(keyHex);
    if (ivHex.length)     e.iv     = DHDataFromHex(ivHex);
    if (inputHex.length)  e.input  = DHDataFromHex(inputHex);
    if (outputHex.length) e.output = DHDataFromHex(outputHex);
    e.publicKeyInfo = [m[@"pk"] isKindOfClass:[NSString class]] ? m[@"pk"] : nil;
    NSString *detail = [m[@"d"] isKindOfClass:[NSString class]] ? m[@"d"] : nil;
    NSUInteger il = [m[@"il"] isKindOfClass:[NSNumber class]] ? [m[@"il"] unsignedIntegerValue] : e.input.length;
    NSUInteger ol = [m[@"ol"] isKindOfClass:[NSNumber class]] ? [m[@"ol"] unsignedIntegerValue] : e.output.length;
    NSMutableArray *notes = [NSMutableArray array];
    if (e.input.length && il > e.input.length)
        [notes addObject:[NSString stringWithFormat:@"input %lu/%lu", (unsigned long)e.input.length, (unsigned long)il]];
    if (e.output.length && ol > e.output.length)
        [notes addObject:[NSString stringWithFormat:@"output %lu/%lu", (unsigned long)e.output.length, (unsigned long)ol]];
    if (notes.count) {
        NSString *suffix = [NSString stringWithFormat:@" [journal truncated: %@]", [notes componentsJoinedByString:@", "]];
        detail = detail.length ? [detail stringByAppendingString:suffix] : suffix;
    }
    e.detail = detail;
    e.callStack = [m[@"l"] isKindOfClass:[NSString class]] ? m[@"l"] : @"";
    return e;
}

+ (instancetype)shared {
    static DHLogStore *s = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [[DHLogStore alloc] init]; });
    return s;
}

- (instancetype)init {
    if ((self = [super init])) {
        for (int c = 0; c <= DHCategoryOther; c++) _buckets[c] = [NSMutableArray array];
        for (int b = 0; b < DHNoiseBoardCount; b++) {
            _noiseBuckets[b] = [NSMutableArray array];
            _noiseCount[b] = 0;
        }
        _queue = dispatch_queue_create("com.decrypthelper.logstore", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(_queue, &kLogQueueKey, &kLogQueueKey, NULL);
        _seqCounter = 0;
        memset(_categoryCounts, 0, sizeof(_categoryCounts));
        _persistenceSurfaces = [NSMutableDictionary dictionary];
        for (NSString *surface in dh_persist_names())
            _persistenceSurfaces[surface] = [@{@"currentFailed":@NO, @"everFailed":@NO, @"failureCount":@0,
                                              @"failedBatches":@0, @"discardedBufferBytes":@0} mutableCopy];
        // Suppress self-observation during actual path probes, as during flush.
        int saved = dh_in_hook; dh_in_hook = 1;
        @try { [self _selectPersistenceDirectory]; } @finally { dh_in_hook = saved; }
        _maxPerCategory  = kDefaultMaxPerCategory;
        _maxLogFileBytes = kDefaultMaxLogFileBytes;
        _journalMaxBytes = kDefaultJournalMaxBytes;
        atomic_init(&_pendingEvents, 0);
        atomic_init(&_droppedEvents, 0);
        for (int c = 0; c <= DHCategoryOther; c++) atomic_init(&_droppedByCategory[c], 0);
        atomic_init(&_journalBytes, 0);
        atomic_init(&_restoredEvents, 0);
        _writeBuf = [NSMutableData dataWithCapacity:kFlushBufferBytes];
        _journalBuf = [NSMutableData dataWithCapacity:32 * 1024];
        _clearMarks = [NSMutableDictionary dictionary];
        // Per-App settings arrive from idhjd; old process-local preferences are not read.
        [self _loadClearMarks];
        // 回载放到日志队列: 不让大 journal 卡住宿主启动/看门狗。append 也走同一队列,
        // dispatch 顺序保证先回载、后追加, 不会覆盖新事件。
        dispatch_async(_queue, ^{ [self _restoreFromJournal]; });
    }
    return self;
}

- (NSString *)logFilePath { return _filePath; }

- (void)_recordPersistenceFailure:(NSString *)surface detail:(NSDictionary *)detail {
    NSMutableDictionary *state = _persistenceSurfaces[surface];
    NSDictionary *previous = state[@"lastFailure"];
    BOOL changed = ![state[@"currentFailed"] boolValue] ||
        ![previous[@"stage"] isEqual:detail[@"stage"]] || ![previous[@"domain"] isEqual:detail[@"domain"]] ||
        ![previous[@"code"] isEqual:detail[@"code"]] || ![previous[@"path"] isEqual:detail[@"path"]];
    state[@"currentFailed"] = @YES; state[@"everFailed"] = @YES;
    state[@"failureCount"] = @([state[@"failureCount"] unsignedLongLongValue] + 1);
    state[@"lastFailure"] = detail;
    if (changed) {
        dh_health_persist_fail_at(surface.UTF8String, [detail[@"stage"] UTF8String], [detail[@"posixCode"] intValue]);
        dh_diag_append(DH_DIAG_GENERAL, "ERR", [[NSString stringWithFormat:@"persistence %@: %@", surface, detail] UTF8String]);
    }
}

- (void)_persistenceSucceeded:(NSString *)surface {
    // Current state may recover. Historical health and lastFailure remain sticky.
    _persistenceSurfaces[surface][@"currentFailed"] = @NO;
}

- (void)_discardPersistenceBuffer:(NSMutableData *)buffer surface:(NSString *)surface {
    // A failed/partial write is not a complete retained batch. Bound memory,
    // count the discarded buffer honestly, and never call it persisted bytes.
    NSMutableDictionary *state = _persistenceSurfaces[surface];
    state[@"failedBatches"] = @([state[@"failedBatches"] unsignedLongLongValue] + 1);
    state[@"discardedBufferBytes"] = @([state[@"discardedBufferBytes"] unsignedLongLongValue] + buffer.length);
    [buffer setLength:0];
}

- (void)_selectPersistenceDirectory {
    const char *envDir = getenv("DH_LOG_DIR");
    BOOL explicit = envDir && envDir[0];
    _preferredDirectory = (explicit ? [NSString stringWithUTF8String:envDir]
        : [NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES) firstObject]) ?: @"";
    NSString *support = [NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES) firstObject];
    NSString *fallback = support.length ? [[support stringByAppendingPathComponent:@"IDH"] stringByAppendingPathComponent:dh_persist_bundle_component()] : @"";
    _historyPresent = dh_persist_has_history(_preferredDirectory);
    _persistenceDirectory = _preferredDirectory;
    _pathSource = explicit ? @"environment" : @"documents";
    _selectionReason = explicit ? @"explicit-DH_LOG_DIR" : @"preferred-directory";
    _preferredFailures = @{}; _fallbackFailures = @{};
    NSDictionary *selectedFailures;
    // Do not abandon fallback history on a later launch merely because an empty
    // Documents became writable. No history migration or merging is attempted.
    if (!explicit && !_historyPresent && dh_persist_has_history(fallback)) {
        _persistenceDirectory = fallback; _pathSource = @"application-support";
        _selectionReason = @"existing-fallback-history";
        selectedFailures = _fallbackFailures = dh_persist_probe(fallback);
    } else {
        selectedFailures = _preferredFailures = dh_persist_probe(_preferredDirectory);
        if (!explicit && selectedFailures.count && !_historyPresent) {
            _fallbackFailures = dh_persist_probe(fallback);
            if (!_fallbackFailures.count) {
                _persistenceDirectory = fallback; _pathSource = @"application-support";
                _selectionReason = @"preferred-unwritable-without-history";
                selectedFailures = @{};
            }
        }
    }
    _filePath = dh_persist_path(_persistenceDirectory, @"log");
    _journalPath = dh_persist_path(_persistenceDirectory, @"journal");
    _clearMarksPath = dh_persist_path(_persistenceDirectory, @"clearMarks");
    if (_preferredFailures.count) {
        NSString *message = [NSString stringWithFormat:@"persistence preferred directory rejected: %@; selected=%@ reason=%@; %@",
                             _preferredDirectory, _persistenceDirectory, _selectionReason, _preferredFailures];
        dh_diag_append(DH_DIAG_GENERAL, "WARN", message.UTF8String);
    }
    for (NSString *surface in selectedFailures)
        [self _recordPersistenceFailure:surface detail:selectedFailures[surface]];
}

- (NSDictionary *)_persistenceStatsLocked {
    NSMutableDictionary *surfaces = [NSMutableDictionary dictionary];
    BOOL failed = NO;
    for (NSString *surface in dh_persist_names()) {
        NSMutableDictionary *state = [_persistenceSurfaces[surface] mutableCopy];
        state[@"path"] = dh_persist_path(_persistenceDirectory, surface);
        surfaces[surface] = state;
        failed |= [state[@"currentFailed"] boolValue];
    }
    return @{@"directory":_persistenceDirectory, @"preferredDirectory":_preferredDirectory,
             @"source":_pathSource, @"selectionReason":_selectionReason,
             @"fallbackUsed":@([_pathSource isEqual:@"application-support"]), @"historyPresent":@(_historyPresent),
             @"preferredFailures":_preferredFailures, @"fallbackFailures":_fallbackFailures,
             @"currentFailed":@(failed), @"surfaces":surfaces,
             @"bufferedLogBytes":@(_writeBuf.length), @"bufferedJournalBytes":@(_journalBuf.length)};
}

// 第 i(1..3) 个滚动备份段路径; 0 = 当前段。
- (NSString *)_segPath:(int)i { return i == 0 || !_filePath.length ? _filePath : [_filePath stringByAppendingFormat:@".%d", i]; }

// ===== 结构化事件日志 (JSONL) 与回载 =====

- (NSString *)journalFilePath { return _journalPath; }

- (NSString *)_journalSegPath:(int)i {
    return i == 0 || !_journalPath.length ? _journalPath : [_journalPath stringByAppendingFormat:@".%d", i];
}

- (void)_loadClearMarks {
    NSError *error = nil;
    NSData *data = [NSData dataWithContentsOfFile:_clearMarksPath options:0 error:&error];
    if (!data) {
        if (error.code != NSFileReadNoSuchFileError || ![error.domain isEqual:NSCocoaErrorDomain])
            [self _recordPersistenceFailure:@"clearMarks" detail:dh_persist_error(@"marks.read", _clearMarksPath, error)];
        return;
    }
    if (!data.length) return; // Newly created neutral probe file.
    NSDictionary *d = [NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:&error];
    if (!d) {
        [self _recordPersistenceFailure:@"clearMarks" detail:dh_persist_error(@"marks.decode", _clearMarksPath, error)];
        return;
    }
    if (![d isKindOfClass:[NSDictionary class]]) return;
    for (id k in d) {
        if (![d[k] isKindOfClass:NSNumber.class]) continue;
        NSNumber *category = [k isKindOfClass:NSNumber.class] ? k : nil;
        if ([k isKindOfClass:NSString.class] && [k length] &&
            [k rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location == NSNotFound)
            category = @([k integerValue]);
        if (category && category.integerValue >= 0 && category.integerValue <= DHCategoryOther)
            _clearMarks[category] = d[k];
    }
}

- (void)_saveClearMarksLocked {
    int saved = dh_in_hook; dh_in_hook = 1;
    @try {
        // Property-list dictionaries require string keys; in-memory category keys
        // remain NSNumber so filtering/clear logic is unchanged.
        NSMutableDictionary *disk = [NSMutableDictionary dictionary];
        for (NSNumber *category in _clearMarks) disk[category.stringValue] = _clearMarks[category];
        NSError *error = nil;
        NSData *data = [NSPropertyListSerialization dataWithPropertyList:disk format:NSPropertyListXMLFormat_v1_0 options:0 error:&error];
        if (!data || ![data writeToFile:_clearMarksPath options:NSDataWritingAtomic error:&error])
            [self _recordPersistenceFailure:@"clearMarks" detail:dh_persist_error(data ? @"marks.write" : @"marks.encode", _clearMarksPath, error)];
        else [self _persistenceSucceeded:@"clearMarks"];
    } @finally { dh_in_hook = saved; }
}

- (uint64_t)_clearMarkForCategory:(NSInteger)c {
    NSNumber *n = _clearMarks[@(c)];
    return n ? n.unsignedLongLongValue : 0;
}

// 事件回载只读文件尾部, 且丢弃可能被截断的第一行。
- (NSData *)_readTailOfFile:(NSString *)path maxBytes:(NSUInteger)maxBytes {
    NSError *error = nil;
    NSFileHandle *fh = [NSFileHandle fileHandleForReadingFromURL:[NSURL fileURLWithPath:path] error:&error];
    if (!fh) {
        [self _recordPersistenceFailure:@"journal" detail:dh_persist_error(@"journal.read-open", path, error)];
        return nil;
    }
    unsigned long long size = [fh seekToEndOfFile];
    unsigned long long start = size > maxBytes ? size - maxBytes : 0;
    [fh seekToFileOffset:start];
    NSData *data = [fh readDataToEndOfFileAndReturnError:&error];
    if (!data) [self _recordPersistenceFailure:@"journal" detail:dh_persist_error(@"journal.read", path, error)];
    [self _closePersistenceHandle:fh surface:@"journal" path:path];
    if (start > 0 && data.length) {
        const uint8_t *b = data.bytes;
        NSUInteger n = data.length, i = 0;
        while (i < n && b[i] != '\n') i++;
        data = (i < n) ? [data subdataWithRange:NSMakeRange(i + 1, n - i - 1)] : [NSData data];
    }
    return data;
}

// Network completions may append old seq values after newer events. The tail
// (and even the newest segment) therefore cannot establish the sequence floor.
// Scan one complete JSONL row at a time without decoding blobs or retaining
// events, independently of replay limits and persistent visibility marks.
- (uint64_t)_journalHighWaterAtPath:(NSString *)path {
    FILE *file = fopen(path.fileSystemRepresentation, "r");
    if (!file) {
        [self _recordPersistenceFailure:@"journal" detail:dh_persist_error(@"journal.high-water-open", path,
            [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil])];
        return 0;
    }
    uint64_t highWater = 0;
    char *line = NULL;
    size_t capacity = 0;
    ssize_t length;
    while ((length = getline(&line, &capacity, file)) >= 0) {
        if (length == 0) continue;
        @autoreleasepool {
            @try {
                // A complete JSON body at EOF still reserves its identity: the
                // next append session's separator may finish that exact row.
                // Partial/invalid JSON is ignored without changing its bytes.
                NSData *data = [NSData dataWithBytesNoCopy:line length:(NSUInteger)length freeWhenDone:NO];
                id row = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
                uint64_t seq = 0;
                if (dh_journal_sequence(row, &seq)) highWater = MAX(highWater, seq);
            } @catch (__unused NSException *ex) {
                // A malformed row must not hide subsequent valid records.
            }
        }
    }
    if (ferror(file)) {
        [self _recordPersistenceFailure:@"journal" detail:dh_persist_error(@"journal.high-water-read", path,
            [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil])];
    }
    free(line);
    if (fclose(file) != 0) {
        [self _recordPersistenceFailure:@"journal" detail:dh_persist_error(@"journal.high-water-close", path,
            [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:nil])];
    }
    return highWater;
}

- (void)_parseJournalData:(NSData *)data into:(NSMutableDictionary<NSNumber *, DHLogEntry *> *)bySeq highWater:(uint64_t *)highWater {
    if (!data.length) return;
    const uint8_t *b = data.bytes;
    NSUInteger n = data.length, start = 0;
    for (NSUInteger i = 0; i < n; i++) {
        if (b[i] != '\n') continue;   // 只处理完整行; 结尾的半行直接忽略
        if (i > start) {
            @try {
                NSData *line = [data subdataWithRange:NSMakeRange(start, i - start)];
                NSDictionary *m = [NSJSONSerialization JSONObjectWithData:line options:0 error:nil];
                DHLogEntry *e = dh_entry_from_journal(m);
                if (e) {
                    // Visibility filters must not make a valid persisted sequence reusable.
                    if (highWater && e.seq > *highWater) *highWater = e.seq;
                    uint64_t mark = [self _clearMarkForCategory:e.category];
                    if (mark != 0 && e.timestampMs != 0 && e.timestampMs <= mark) {
                        // 用户已清过该类, 重启后不复活旧事件
                    } else {
                        bySeq[@(e.seq)] = e;   // 同 seq 以最后一次为准 (网络响应补全会重写同一 seq)
                    }
                }
            } @catch (__unused NSException *ex) {
                // 单行损坏直接跳过, 不影响其余事件回载
            }
        }
        start = i + 1;
    }
}

- (void)_restoreFromJournal {
    NSFileManager *fm = [NSFileManager defaultManager];
    NSMutableDictionary<NSNumber *, DHLogEntry *> *bySeq = [NSMutableDictionary dictionary];
    uint64_t highWater = 0;
    // Event replay is bounded, but the sequence floor must include every retained segment.
    int saved = dh_in_hook; dh_in_hook = 1;   // 回载读文件不能被 file hook 再记录/递归
    @try {
        for (int seg = 0; seg <= kJournalRotatedBackups; seg++) {
            NSString *path = [self _journalSegPath:seg];
            if (![fm fileExistsAtPath:path]) continue;
            highWater = MAX(highWater, [self _journalHighWaterAtPath:path]);
            if (bySeq.count >= kJournalRestoreMaxEvents) continue;
            NSData *tail = [self _readTailOfFile:path maxBytes:kJournalTailBytes];
            NSMutableDictionary<NSNumber *, DHLogEntry *> *segment = [NSMutableDictionary dictionary];
            [self _parseJournalData:tail into:segment highWater:&highWater];
            // Within one segment the last response wins. Across segments the
            // newer one was read first and must not be overwritten by an older
            // request/response with the same identity.
            for (NSNumber *seq in segment) if (!bySeq[seq]) bySeq[seq] = segment[seq];
        }
    } @catch (__unused NSException *ex) {
        [bySeq removeAllObjects];
        dh_diag_append(DH_DIAG_GENERAL, "WARN", "journal 回载异常, 本次跳过回载");
    } @finally {
        dh_in_hook = saved;
    }
    _seqCounter = MAX(_seqCounter, highWater);
    if (bySeq.count == 0) return;

    NSArray<DHLogEntry *> *all = [bySeq.allValues sortedArrayUsingComparator:^NSComparisonResult(DHLogEntry *a, DHLogEntry *b) {
        return a.seq < b.seq ? NSOrderedAscending : (a.seq > b.seq ? NSOrderedDescending : NSOrderedSame);
    }];
    if (all.count > kJournalRestoreMaxEvents) {
        all = [all subarrayWithRange:NSMakeRange(all.count - kJournalRestoreMaxEvents, kJournalRestoreMaxEvents)];
    }

    NSMutableArray *perCat[DHCategoryOther + 1];
    for (int c = 0; c <= DHCategoryOther; c++) perCat[c] = [NSMutableArray array];
    for (DHLogEntry *e in all) {
        NSMutableArray *arr = perCat[e.category];
        [arr addObject:e];
        if (arr.count > _maxPerCategory) [arr removeObjectsInRange:NSMakeRange(0, arr.count - _maxPerCategory)];
    }

    NSUInteger restored = 0;
    uint64_t maxSeq = highWater;
    for (int c = 0; c <= DHCategoryOther; c++) {
        _buckets[c] = perCat[c];
        _categoryCounts[c] = perCat[c].count;
        restored += perCat[c].count;
        DHLogEntry *last = [perCat[c] lastObject];
        if (last && last.seq > maxSeq) maxSeq = last.seq;
    }
    _seqCounter = MAX(_seqCounter, maxSeq);
    atomic_store_explicit(&_restoredEvents, restored, memory_order_relaxed);
    if (restored > 0) {
        NSString *msg = [NSString stringWithFormat:@"journal 回载完成: %lu 条事件 (max seq %llu)",
                         (unsigned long)restored, (unsigned long long)maxSeq];
        dh_diag_append(DH_DIAG_GENERAL, "INFO", msg.UTF8String);
    }
}

- (void)_journalOpenLocked {
    unsigned long long bytes = 0;
    _journalFH = [self _openAppendPath:_journalPath surface:@"journal" bytes:&bytes];
    if (_journalFH) {
        atomic_store_explicit(&_journalBytes, bytes, memory_order_relaxed);
        // Keep every preexisting byte, including a crash-truncated final row.
        // Separate this new append session so that row cannot swallow its first
        // valid event. Blank JSONL rows are already ignored by both readers.
        [_journalBuf replaceBytesInRange:NSMakeRange(0, 0) withBytes:"\n" length:1];
    }
}

- (void)_journalRotateLocked {
    [self _closePersistenceHandle:_journalFH surface:@"journal" path:_journalPath]; _journalFH = nil;
    if (![self _removePersistencePath:[self _journalSegPath:kJournalRotatedBackups] surface:@"journal" stage:@"rotate.remove"]) return;
    for (int i = kJournalRotatedBackups - 1; i >= 0; i--) {
        NSString *from = [self _journalSegPath:i], *to = [self _journalSegPath:i + 1];
        if (![self _movePersistencePath:from to:to surface:@"journal"]) return;
    }
    atomic_store_explicit(&_journalBytes, 0, memory_order_relaxed);
}

// 须在 _flushLocked 内调用 (dh_in_hook 已置位)。
- (void)_journalFlushLocked {
    if (_journalBuf.length == 0) return;
    if (!_journalFH) [self _journalOpenLocked];
    if (!_journalFH) { [self _discardPersistenceBuffer:_journalBuf surface:@"journal"]; return; }
    NSUInteger n = _journalBuf.length;
    if ([self _writePersistenceBuffer:_journalBuf handle:_journalFH surface:@"journal" path:_journalPath]) {
        atomic_fetch_add_explicit(&_journalBytes, n, memory_order_relaxed);
    } else {
        [self _closePersistenceHandle:_journalFH surface:@"journal" path:_journalPath]; _journalFH = nil;
        [self _discardPersistenceBuffer:_journalBuf surface:@"journal"];
    }
    [_journalBuf setLength:0];
    if (atomic_load_explicit(&_journalBytes, memory_order_relaxed) >= _journalMaxBytes)
        [self _journalRotateLocked];
}

- (void)flush {
    if (dispatch_get_specific(&kLogQueueKey) == &kLogQueueKey) {
        [self _flushLocked];
        return;
    }
    dispatch_sync(_queue, ^{ [self _flushLocked]; });
}

- (NSUInteger)maxPerCategory {
    __block NSUInteger n; dispatch_sync(_queue, ^{ n = self->_maxPerCategory; }); return n;
}
- (void)setMaxPerCategory:(NSUInteger)n {
    if (n == 0) return;
    dispatch_async(_queue, ^{
        self->_maxPerCategory = n;
        for (int c = 0; c <= DHCategoryOther; c++) {   // 立即按新上限裁剪各桶
            NSMutableArray *b = self->_buckets[c];
            if (b.count > n) [b removeObjectsInRange:NSMakeRange(0, b.count - n)];
        }
        // idhjd owns persistence; no process-local settings mirror.
    });
}
- (unsigned long long)maxLogFileBytes {
    __block unsigned long long n; dispatch_sync(_queue, ^{ n = self->_maxLogFileBytes; }); return n;
}
- (void)setMaxLogFileBytes:(unsigned long long)bytes {
    dispatch_async(_queue, ^{ self->_maxLogFileBytes = bytes; });
}
- (unsigned long long)totalLogBytes {
    unsigned long long total = 0;
    NSFileManager *fm = [NSFileManager defaultManager];
    for (int i = 0; i <= kMaxRotatedBackups; i++) {
        NSDictionary *a = [fm attributesOfItemAtPath:[self _segPath:i] error:nil];
        if (a) total += [(NSNumber *)a[NSFileSize] unsignedLongLongValue];
    }
    return total;
}

- (NSDictionary<NSString *, id> *)pipelineStats {
    __block NSDictionary *persistence;
    __block BOOL sequenceExhausted;
    dispatch_block_t snapshot = ^{
        persistence = [self _persistenceStatsLocked];
        sequenceExhausted = self->_seqCounter >= UINT64_MAX - 1;
    };
    if (dispatch_get_specific(&kLogQueueKey) == &kLogQueueKey) snapshot();
    else dispatch_sync(_queue, snapshot);
    NSMutableDictionary *byCat = [NSMutableDictionary dictionary];
    for (NSInteger c = 0; c <= DHCategoryOther; c++) {
        uint64_t n = atomic_load_explicit(&_droppedByCategory[c], memory_order_relaxed);
        if (n > 0) byCat[@(dh_log_category_name((int)c))] = @(n);
    }
    unsigned long long rss = 0;
    mach_task_basic_info_data_t info;
    mach_msg_type_number_t count = MACH_TASK_BASIC_INFO_COUNT;
    if (task_info(mach_task_self(), MACH_TASK_BASIC_INFO, (task_info_t)&info, &count) == KERN_SUCCESS)
        rss = info.resident_size;
    return @{
        @"pending":           @(atomic_load_explicit(&_pendingEvents, memory_order_relaxed)),
        @"dropped":           @([self droppedEventCount]),
        @"droppedByCategory": byCat,
        @"sequenceExhausted": @(sequenceExhausted),
        @"sequenceError": sequenceExhausted ? @"sequence_exhausted" : NSNull.null,
        @"sequenceExhaustedDrops": @(atomic_load_explicit(&_sequenceExhaustedDrops, memory_order_relaxed)),
        @"rss":               @(rss),
        @"journalBytes":      @(atomic_load_explicit(&_journalBytes, memory_order_relaxed)),
        @"journalMaxBytes":   @(_journalMaxBytes),
        @"restoredEvents":    @(atomic_load_explicit(&_restoredEvents, memory_order_relaxed)),
        @"softLimit":         @(kSoftPendingLimit),
        @"hardLimit":         @(kHardPendingLimit),
        @"persistence":       persistence,
    };
}

- (uint64_t)droppedEventCount {
    return atomic_load_explicit(&_droppedEvents, memory_order_relaxed);
}

// 噪点判定: 仅对该条目所属板块的特征串做匹配。
static BOOL dh_noise_entry_matches_board(DHLogEntry *entry, DHNoiseBoard board) {
    if (dh_noise_matches_for_board(board, DHUTF8FromData(entry.input))) return YES;
    if (dh_noise_matches_for_board(board, entry.detail)) return YES;
    return NO;
}

#if DH_DEVICE_SESSIONS
- (void)enqueueSessionBoundary:(dispatch_block_t)boundary {
    dispatch_async(_queue, boundary);
}
#endif

// Queue-confined allocation. UINT64_MAX is the invalid/wrap sentinel rejected
// by journal recovery. Finite capacity must fail visibly, never wrap or reset.
- (BOOL)_assignSequenceLocked:(DHLogEntry *)entry category:(NSInteger)category {
    if (_seqCounter >= UINT64_MAX - 1) {
        uint64_t n = atomic_fetch_add_explicit(&_sequenceExhaustedDrops, 1, memory_order_relaxed) + 1;
        atomic_fetch_add_explicit(&_droppedEvents, 1, memory_order_relaxed);
        atomic_fetch_add_explicit(&_droppedByCategory[category], 1, memory_order_relaxed);
        if (n == 1 || n % 1000 == 0)
            dh_diag_append(DH_DIAG_GENERAL, "ERROR", "sequence_exhausted: new event rejected; retained journal and sequence floor preserved");
        return NO;
    }
    entry.seq = ++_seqCounter;
    return YES;
}

- (void)append:(DHLogEntry *)entry {
#if DH_DEVICE_SESSIONS
    if(!dh_capture_ready())return;
#endif
    if (self.paused || entry == nil) return;
    DHStampEvent(entry);
    // tid/tsMs 必须在调用(被 hook)线程上取, 即 dispatch_async 之前 —— 否则线程号会变成串行队列的。
    if (entry.timestampMs == 0) {
        struct timeval tv; gettimeofday(&tv, NULL);
        entry.timestampMs = (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
    }
    if (entry.threadId == 0) { uint64_t t = 0; pthread_threadid_np(NULL, &t); entry.threadId = t; }
    NSInteger ci = (entry.category >= 0 && entry.category <= DHCategoryOther) ? entry.category : DHCategoryOther;
    if (dh_capture_cat_paused((int)ci)) return;            // 该分类在当前进程暂停；不改已保存的应用策略

    // 背压: 低价值分类(系统/文件/其它)在 soft 水位开始丢弃; 所有分类到 hard 水位都丢弃。
    // 高价值事件(加解密/网络/Keychain)在 hard 之前全部保留, 不改变正常使用体验。
    BOOL lowPriority = (ci == DHCategorySystem || ci == DHCategoryFile || ci == DHCategoryOther);
    int64_t pending = atomic_fetch_add_explicit(&_pendingEvents, 1, memory_order_relaxed) + 1;
    if (pending > kHardPendingLimit || (pending > kSoftPendingLimit && lowPriority)) {
        atomic_fetch_sub_explicit(&_pendingEvents, 1, memory_order_relaxed);
        [self _noteDroppedForCategory:ci pending:pending];
        return;
    }

    DHNoiseBoard board = dh_noise_board_for_category(ci);
    dispatch_async(_queue, ^{
        @try {
            if (![self _assignSequenceLocked:entry category:ci]) return;
            // 噪点判定移到串行队列, 宿主线程只做捕获; 匹配失败也只是少一次降噪, 不影响正确性。
            BOOL noisy = dh_noise_enabled_for_board(board) && dh_noise_entry_matches_board(entry, board);
            NSMutableArray *b = noisy ? self->_noiseBuckets[board] : self->_buckets[ci];
            [b addObject:entry];
            if (b.count > self->_maxPerCategory)
                [b removeObjectsInRange:NSMakeRange(0, b.count - self->_maxPerCategory)];
            if (noisy) self->_noiseCount[board]++;
            else       self->_categoryCounts[ci]++;
            [self _persist:entry noisy:noisy];   // 噪点条目仍照常落盘, 保持「崩溃可闭环取证」承诺
#if DH_DEVICE_SESSIONS
            dh_session_record(entry, NO);
#endif
        } @finally {
            atomic_fetch_sub_explicit(&self->_pendingEvents, 1, memory_order_relaxed);
        }
    });
}

// 累计被背压丢弃的事件并低频写诊断。热路径只做原子加法, 每 1000 条才格式化一次。
- (void)_noteDroppedForCategory:(NSInteger)ci pending:(int64_t)pending {
    uint64_t d = atomic_fetch_add_explicit(&_droppedEvents, 1, memory_order_relaxed) + 1;
    atomic_fetch_add_explicit(&_droppedByCategory[ci], 1, memory_order_relaxed);
    if (d == 1 || (d % 1000) == 0) {
        dh_diag_append(DH_DIAG_GENERAL, "WARN",
            [[NSString stringWithFormat:
              @"log pipeline overload: pending=%lld dropped=%llu category=%s (soft=%lld hard=%lld)",
              (long long)pending, (unsigned long long)d, dh_log_category_name((int)ci),
              (long long)kSoftPendingLimit, (long long)kHardPendingLimit] UTF8String]);
    }
}

// 网络请求先记「只有请求」的条目, 响应到达后用「请求+响应」的完整条目原位替换。
// 为什么不原地改旧条目: 序列化读者在队列外读取 e.detail/e.output, 若在另一线程释放旧值会竞态崩溃。
// 换整条对象引用 (旧对象不可变) 则读者要么拿到旧完整对象、要么拿到新完整对象, 永不撕裂。
- (void)replaceNetworkEntry:(DHLogEntry *)oldEntry with:(DHLogEntry *)newEntry {
    if (newEntry == nil) return;
    if (oldEntry == nil) { [self append:newEntry]; return; }
    newEntry.eventContext = oldEntry.eventContext;
    if (!newEntry.eventPayload) newEntry.eventPayload = oldEntry.eventPayload;
    if (!newEntry.eventContext && !oldEntry.restoredFromJournal) DHStampEvent(newEntry);
    // tid/tsMs 与 append 同理: 必须在调用(被 hook)线程取, 即 dispatch 之前。
    if (newEntry.timestampMs == 0) {
        struct timeval tv; gettimeofday(&tv, NULL);
        newEntry.timestampMs = (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
    }
    if (newEntry.threadId == 0) { uint64_t t = 0; pthread_threadid_np(NULL, &t); newEntry.threadId = t; }
    // 网络响应是高价值事件: 只在 hard 水位丢弃; 低于 hard 时无条件排队。
    int64_t pending = atomic_fetch_add_explicit(&_pendingEvents, 1, memory_order_relaxed) + 1;
    if (pending > kHardPendingLimit) {
        atomic_fetch_sub_explicit(&_pendingEvents, 1, memory_order_relaxed);
        [self _noteDroppedForCategory:DHCategoryNetwork pending:pending];
        return;
    }
    dispatch_async(_queue, ^{
        @try {
            NSMutableArray *nb = self->_buckets[DHCategoryNetwork];
            NSUInteger idx = [nb indexOfObjectIdenticalTo:oldEntry];   // 指针身份, 不用 isEqual
            if (idx != NSNotFound) {
                newEntry.seq = oldEntry.seq;
                nb[idx] = newEntry;
                [self _persist:newEntry noisy:NO];
#if DH_DEVICE_SESSIONS
                dh_session_record(newEntry, YES);
#endif
                return;
            }
            for (int b = 0; b < DHNoiseBoardCount; b++) {   // 也可能被路由进噪声桶
                NSUInteger ni = [self->_noiseBuckets[b] indexOfObjectIdenticalTo:oldEntry];
                if (ni != NSNotFound) {
                    newEntry.seq = oldEntry.seq;
                    self->_noiseBuckets[b][ni] = newEntry;
                    [self _persist:newEntry noisy:YES];
#if DH_DEVICE_SESSIONS
                    dh_session_record(newEntry, YES);
#endif
                    return;
                }
            }
            // 旧条目已被裁剪淘汰: 退化为追加一条完整记录。
            if (![self _assignSequenceLocked:newEntry category:DHCategoryNetwork]) return;
#if DH_DEVICE_SESSIONS
            dh_session_record(newEntry, YES);
#endif
            [nb addObject:newEntry];
            if (nb.count > self->_maxPerCategory)
                [nb removeObjectsInRange:NSMakeRange(0, nb.count - self->_maxPerCategory)];
            self->_categoryCounts[DHCategoryNetwork]++;
            [self _persist:newEntry noisy:NO];
        } @finally {
            atomic_fetch_sub_explicit(&self->_pendingEvents, 1, memory_order_relaxed);
        }
    });
}

- (void)setPaused:(BOOL)paused forCategory:(DHCategory)cat {
    if (cat < 0 || cat > DHCategoryOther) return;
    dh_capture_set_cat_paused((int)cat, paused ? 1 : 0);   // 当前进程原子状态，不写应用配置
}
- (BOOL)isPausedForCategory:(DHCategory)cat {
    if (cat < 0 || cat > DHCategoryOther) return NO;
    return dh_capture_cat_paused((int)cat) ? YES : NO;
}

// 合并所有桶并按 seq 升序 (供「全部」视图 / 落盘快照)。须在 _queue 内调用。
- (NSArray<DHLogEntry *> *)_mergedAllLocked {
    NSMutableArray *all = [NSMutableArray array];
    for (int c = 0; c <= DHCategoryOther; c++) [all addObjectsFromArray:_buckets[c]];
    [all sortUsingComparator:^NSComparisonResult(DHLogEntry *a, DHLogEntry *b) {
        return a.seq < b.seq ? NSOrderedAscending : (a.seq > b.seq ? NSOrderedDescending : NSOrderedSame);
    }];
    return all;
}

// 取某分类切片: -2=加密/其它组(0..3,8); -3=系统组(文件+模块); 0..Other=单桶; 其它=全部。须在 _queue 内调用。
- (NSArray<DHLogEntry *> *)_categorySliceLocked:(NSInteger)cat {
    if (cat == -2) {
        NSMutableArray *m = [NSMutableArray array];
        for (int c = DHCategoryDigest; c <= DHCategoryOther; c++) if (DHCategoryIsCryptoGroup(c)) [m addObjectsFromArray:_buckets[c]];
        [m sortUsingComparator:^NSComparisonResult(DHLogEntry *a, DHLogEntry *b) {
            return a.seq < b.seq ? NSOrderedAscending : (a.seq > b.seq ? NSOrderedDescending : NSOrderedSame);
        }];
        return m;
    }
    if (cat == -3) {
        NSMutableArray *m = [NSMutableArray array];
        [m addObjectsFromArray:_buckets[DHCategoryFile]];
        [m addObjectsFromArray:_buckets[DHCategorySystem]];
        [m sortUsingComparator:^NSComparisonResult(DHLogEntry *a, DHLogEntry *b) {
            return a.seq < b.seq ? NSOrderedAscending : (a.seq > b.seq ? NSOrderedDescending : NSOrderedSame);
        }];
        return m;
    }
    if (cat >= 0 && cat <= DHCategoryOther) return [_buckets[cat] copy];
    return [self _mergedAllLocked];
}

// 把一条日志格式化成可读文本块(落盘与「按板块下载」共用同一格式)。
static NSMutableString *dh_entry_block(DHLogEntry *e) {
    NSMutableString *s = [NSMutableString string];
    [s appendString:@"========================================\n"];
    [s appendFormat:@"#%llu  [%@]  %@  %@\n",
        (unsigned long long)e.seq, e.timestamp, e.algorithm ?: @"?", e.operation ?: @""];
    if (e.key) {
        [s appendFormat:@"-- KEY (%lu bytes) hex:\n%@\n", (unsigned long)e.key.length,
            DHHexFromData([e.key subdataWithRange:NSMakeRange(0, MIN(e.key.length, kMaxBlobLogged))])];
    }
    if (e.iv) {
        [s appendFormat:@"-- IV (%lu bytes) hex:\n%@\n", (unsigned long)e.iv.length,
            DHHexFromData([e.iv subdataWithRange:NSMakeRange(0, MIN(e.iv.length, kMaxBlobLogged))])];
    }
    if (e.publicKeyInfo) {
        [s appendFormat:@"-- KeyInfo: %@\n", e.publicKeyInfo];
    }
    if (e.detail) {
        [s appendFormat:@"-- Detail: %@\n", e.detail];
    }
    if (e.input) {
        NSData *d = e.input.length > kMaxBlobLogged
            ? [e.input subdataWithRange:NSMakeRange(0, kMaxBlobLogged)] : e.input;
        [s appendFormat:@"-- INPUT (%lu bytes)\nUTF-8: %@\nHex: %@\nDump:\n%@\n",
            (unsigned long)e.input.length, DHUTF8FromData(d), DHHexFromData(d), DHHexDumpFromData(d)];
    }
    if (e.output) {
        NSData *d = e.output.length > kMaxBlobLogged
            ? [e.output subdataWithRange:NSMakeRange(0, kMaxBlobLogged)] : e.output;
        [s appendFormat:@"-- OUTPUT (%lu bytes)\nHex: %@\n", (unsigned long)e.output.length, DHHexFromData(d)];
    }
    if (e.callStack.length) {
        [s appendFormat:@"-- CallStack:\n%@\n", e.callStack];
    }
    [s appendString:@"\n"];
    return s;
}

// 建立/恢复常开 append 句柄 (须在 _queue 内 + dh_in_hook 已置位)。文件不存在则创建。
- (NSFileHandle *)_openAppendPath:(NSString *)path surface:(NSString *)surface bytes:(unsigned long long *)bytes {
    int fd = path.length ? open(path.fileSystemRepresentation, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NONBLOCK, 0600) : -1;
    if (fd < 0) {
        int code = path.length ? errno : EINVAL;
        [self _recordPersistenceFailure:surface detail:dh_persist_error(@"file.open", path, dh_persist_posix(code, path))];
        return nil;
    }
    struct stat st;
    int result = fstat(fd, &st), code = result ? errno : 0;
    if (result || !S_ISREG(st.st_mode)) {
        close(fd);
        [self _recordPersistenceFailure:surface detail:dh_persist_error(@"file.type", path, dh_persist_posix(result ? code : EINVAL, path))];
        return nil;
    }
    *bytes = (unsigned long long)st.st_size;
    return [[NSFileHandle alloc] initWithFileDescriptor:fd closeOnDealloc:YES];
}

static NSError *dh_persist_exception(NSException *exception) {
    id error = exception.userInfo[NSUnderlyingErrorKey];
    if ([error isKindOfClass:NSError.class]) return error;
    return [NSError errorWithDomain:@"DHLogStoreException" code:-1
                          userInfo:@{NSLocalizedDescriptionKey:exception.reason ?: exception.name}];
}

- (BOOL)_writePersistenceBuffer:(NSData *)buffer handle:(NSFileHandle *)handle surface:(NSString *)surface path:(NSString *)path {
    NSError *error = nil;
    @try {
        if ([handle writeData:buffer error:&error]) { [self _persistenceSucceeded:surface]; return YES; }
    } @catch (NSException *exception) { error = dh_persist_exception(exception); }
    [self _recordPersistenceFailure:surface detail:dh_persist_error(@"file.write", path, error)];
    return NO;
}

- (void)_closePersistenceHandle:(NSFileHandle *)handle surface:(NSString *)surface path:(NSString *)path {
    if (!handle) return;
    NSError *error = nil;
    @try { if ([handle closeAndReturnError:&error]) return; }
    @catch (NSException *exception) { error = dh_persist_exception(exception); }
    // Preserve the originating write error; close is only the cleanup phase then.
    if (![_persistenceSurfaces[surface][@"currentFailed"] boolValue])
        [self _recordPersistenceFailure:surface detail:dh_persist_error(@"file.close", path, error)];
}

- (BOOL)_removePersistencePath:(NSString *)path surface:(NSString *)surface stage:(NSString *)stage {
    if (!path.length) {
        [self _recordPersistenceFailure:surface detail:dh_persist_error(stage, path, dh_persist_posix(EINVAL, path))];
        return NO;
    }
    NSError *error = nil;
    if ([NSFileManager.defaultManager removeItemAtPath:path error:&error]) return YES;
    NSDictionary *detail = dh_persist_error(stage, path, error);
    if ([detail[@"posixCode"] intValue] == ENOENT ||
        ([error.domain isEqual:NSCocoaErrorDomain] && error.code == NSFileNoSuchFileError)) return YES;
    [self _recordPersistenceFailure:surface detail:detail];
    return NO;
}

- (BOOL)_movePersistencePath:(NSString *)from to:(NSString *)to surface:(NSString *)surface {
    struct stat st;
    if (lstat(from.fileSystemRepresentation, &st) != 0) {
        int code = errno;
        if (code == ENOENT) return YES;
        [self _recordPersistenceFailure:surface detail:dh_persist_error(@"rotate.stat", from, dh_persist_posix(code, from))];
        return NO;
    }
    NSError *error = nil;
    if ([NSFileManager.defaultManager moveItemAtPath:from toPath:to error:&error]) return YES;
    [self _recordPersistenceFailure:surface detail:dh_persist_error(@"rotate.move", from, error)];
    return NO;
}

- (void)_openLogHandleLocked {
    _logFH = [self _openAppendPath:_filePath surface:@"log" bytes:&_logBytes];
}

// 滚动归档 (须在 _queue 内 + dh_in_hook 已置位): 删最旧 .3, 依次 .2→.3 / .1→.2 / 当前→.1, 下次写入重建当前段。
- (void)_rotateLocked {
    [self _closePersistenceHandle:_logFH surface:@"log" path:_filePath]; _logFH = nil;
    if (![self _removePersistencePath:[self _segPath:kMaxRotatedBackups] surface:@"log" stage:@"rotate.remove"]) return;
    for (int i = kMaxRotatedBackups - 1; i >= 0; i--) {
        NSString *from = [self _segPath:i], *to = [self _segPath:i + 1];
        if (![self _movePersistencePath:from to:to surface:@"log"]) return;
    }
    _logBytes = 0;
}

- (void)_flushLocked {
    if (_writeBuf.length == 0 && _journalBuf.length == 0) return;
    // 关键: 落盘自身的 open/write(写 decrypt_helper.log) 不能被 file hook 再记录, 否则
    // write -> 记录 -> append -> _persist -> write 无限自我循环. 落盘期间置 dh_in_hook。
    int saved = dh_in_hook; dh_in_hook = 1;
    @try {
        if (_writeBuf.length > 0) {
            if (!_logFH) [self _openLogHandleLocked];
            if (!_logFH) {
                [self _discardPersistenceBuffer:_writeBuf surface:@"log"];
            } else {
                NSUInteger n = _writeBuf.length;
                if ([self _writePersistenceBuffer:_writeBuf handle:_logFH surface:@"log" path:_filePath]) {
                    _logBytes += n;
                } else {
                    [self _closePersistenceHandle:_logFH surface:@"log" path:_filePath]; _logFH = nil;
                    [self _discardPersistenceBuffer:_writeBuf surface:@"log"];
                }
                [_writeBuf setLength:0];
                if (_maxLogFileBytes > 0 && _logBytes >= _maxLogFileBytes) [self _rotateLocked];
            }
        }
        [self _journalFlushLocked];   // 结构化事件日志与文本日志同批落盘
    } @finally {
        dh_in_hook = saved;
    }
}

- (void)_persist:(DHLogEntry *)e noisy:(BOOL)noisy {
    NSMutableString *s = dh_entry_block(e);
    NSData *bytes = [s dataUsingEncoding:NSUTF8StringEncoding];
    if (!bytes) { DH_ERR(@"日志 UTF-8 编码失败, 丢弃 #%llu", (unsigned long long)e.seq); return; }
    // 文本日志批量落盘: 先进 64KB 缓冲, 满缓冲或 150ms 到点再 write 一次。
    if (!_writeBuf) _writeBuf = [NSMutableData dataWithCapacity:kFlushBufferBytes];
    [_writeBuf appendData:bytes];

    // 结构化事件日志只记非噪点事件, 供重启回载; 与文本日志同批写入。
    if (!noisy) {
        NSData *journal = dh_journal_line(e);
        if (journal.length) {
            if (!_journalBuf) _journalBuf = [NSMutableData dataWithCapacity:32 * 1024];
            [_journalBuf appendData:journal];
        }
    }

    // 高价值事件(加解密/网络/Keychain)逐条落盘: 崩溃最多丢当前这一条;
    // 低价值(文件/系统/其它)继续批量写, 把事件洪水下的 I/O 降下来。
    BOOL highValue = (e.category == DHCategoryDigest || e.category == DHCategoryHMAC ||
                      e.category == DHCategorySymmetric || e.category == DHCategoryAsymmetric ||
                      e.category == DHCategoryNetwork || e.category == DHCategoryKeychain);
    if (highValue || _writeBuf.length >= kFlushBufferBytes || _journalBuf.length >= kFlushBufferBytes) {
        [self _flushLocked];
    } else if (!_flushScheduled) {
        _flushScheduled = YES;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(kFlushIntervalMs * NSEC_PER_MSEC)), _queue, ^{
            self->_flushScheduled = NO;
            [self _flushLocked];
        });
    }
}

- (NSArray<DHLogEntry *> *)snapshot {
    __block NSArray *r = nil;
    dispatch_sync(_queue, ^{ r = [self _mergedAllLocked]; });
    return r;
}

- (NSArray<DHLogEntry *> *)snapshotMatching:(NSString *)keyword
                                    category:(NSInteger)categoryOrMinusOne {
    __block NSArray *src = nil;
    dispatch_sync(_queue, ^{ src = [self _categorySliceLocked:categoryOrMinusOne]; });
    if (!keyword || keyword.length == 0) return src;

    NSMutableArray *out = [NSMutableArray array];
    NSString *kw = [keyword lowercaseString];
    for (DHLogEntry *e in src) {
        BOOL hit = NO;
        if ([[e.algorithm lowercaseString] containsString:kw]) hit = YES;
        else if ([[e.operation lowercaseString] containsString:kw]) hit = YES;
        else if (e.detail && [[e.detail lowercaseString] containsString:kw]) hit = YES;   // 文件/系统按路径搜
        else if (e.input && [[DHUTF8FromData(e.input) lowercaseString] containsString:kw]) hit = YES;
        else if (e.input && [[DHHexFromData(e.input) lowercaseString] containsString:kw]) hit = YES;
        else if (e.output && [[DHHexFromData(e.output) lowercaseString] containsString:kw]) hit = YES;
        if (hit) [out addObject:e];
    }
    return out;
}

- (DHLogEntry *)entryWithSeq:(uint64_t)seq {
    __block DHLogEntry *r = nil;
    dispatch_sync(_queue, ^{
        // 各桶倒着找, 命中率高 (用户多看最新)
        for (int c = 0; c <= DHCategoryOther && !r; c++) {
            NSMutableArray *b = self->_buckets[c];
            for (NSInteger i = (NSInteger)b.count - 1; i >= 0; i--) {
                DHLogEntry *e = b[i];
                if (e.seq == seq) { r = e; break; }
            }
        }
        if (!r) {
            for (int b = 0; b < DHNoiseBoardCount && !r; b++) {
                NSMutableArray *bucket = self->_noiseBuckets[b];
                for (NSInteger i = (NSInteger)bucket.count - 1; i >= 0; i--) {
                    DHLogEntry *e = bucket[i];
                    if (e.seq == seq) { r = e; break; }
                }
            }
        }
    });
    return r;
}

- (NSUInteger)totalCount {
    __block NSUInteger n;
    dispatch_sync(_queue, ^{ n = (NSUInteger)self->_seqCounter; });
    return n;
}

- (NSUInteger)countForCategory:(DHCategory)cat {
    if (cat < 0 || cat > DHCategoryOther) return 0;
    __block NSUInteger n;
    dispatch_sync(_queue, ^{ n = self->_categoryCounts[cat]; });
    return n;
}

- (void)clearMemoryEvents {
    [self clearMemoryEventsForCategory:-1];
}

- (void)clearMemoryEventsForCategory:(NSInteger)category {
    if (category < -1 || category > DHCategoryOther) return;
    dispatch_async(_queue, ^{
        if (category == -1) {
            for (int c = 0; c <= DHCategoryOther; c++) [self->_buckets[c] removeAllObjects];
            memset(self->_categoryCounts, 0, sizeof(self->_categoryCounts));
        } else {
            [self->_buckets[category] removeAllObjects];
            self->_categoryCounts[category] = 0;
        }
        // This is a view operation, not a history reset: do not reset _seqCounter,
        // drop pending buffers, write durable clear marks, close handles or remove files.
    });
}

- (void)clearAll {
    dispatch_async(_queue, ^{
        for (int c = 0; c <= DHCategoryOther; c++) [self->_buckets[c] removeAllObjects];
        self->_seqCounter = 0;
        memset(self->_categoryCounts, 0, sizeof(self->_categoryCounts));
        int saved = dh_in_hook; dh_in_hook = 1;
        [self->_writeBuf setLength:0];    // 清空时丢弃尚未落盘的旧数据
        [self->_journalBuf setLength:0];
        [self _closePersistenceHandle:self->_logFH surface:@"log" path:self->_filePath]; self->_logFH = nil; self->_logBytes = 0;
        [self _closePersistenceHandle:self->_journalFH surface:@"journal" path:self->_journalPath]; self->_journalFH = nil;
        atomic_store_explicit(&self->_journalBytes, 0, memory_order_relaxed);
        atomic_store_explicit(&self->_restoredEvents, 0, memory_order_relaxed);
        for (int i = 0; i <= kMaxRotatedBackups; i++)   // 当前段 + 所有滚动备份段
            [self _removePersistencePath:[self _segPath:i] surface:@"log" stage:@"clear.remove"];
        for (int i = 0; i <= kJournalRotatedBackups; i++)
            [self _removePersistencePath:[self _journalSegPath:i] surface:@"journal" stage:@"clear.remove"];
        [self _removePersistencePath:self->_clearMarksPath surface:@"clearMarks" stage:@"clear.remove"];
        [self->_clearMarks removeAllObjects];
        dh_in_hook = saved;
    });
}

- (void)clearCategory:(NSInteger)cat {
    dispatch_async(_queue, ^{
        struct timeval tv; gettimeofday(&tv, NULL);
        uint64_t nowMs = (uint64_t)tv.tv_sec * 1000ULL + (uint64_t)(tv.tv_usec / 1000);
        NSMutableArray<NSNumber *> *marked = [NSMutableArray array];
        if (cat == -2) {            // 加密组
            for (int c = DHCategoryDigest; c <= DHCategoryOther; c++) if (DHCategoryIsCryptoGroup(c)) {
                [self->_buckets[c] removeAllObjects]; self->_categoryCounts[c] = 0;
                [marked addObject:@(c)];
            }
        } else if (cat == -3) {     // 系统组(文件+模块)
            [self->_buckets[DHCategoryFile] removeAllObjects];
            [self->_buckets[DHCategorySystem] removeAllObjects];
            self->_categoryCounts[DHCategoryFile] = 0;
            self->_categoryCounts[DHCategorySystem] = 0;
            [marked addObject:@(DHCategoryFile)];
            [marked addObject:@(DHCategorySystem)];
        } else if (cat >= 0 && cat <= DHCategoryOther) {
            [self->_buckets[cat] removeAllObjects]; self->_categoryCounts[cat] = 0;
            [marked addObject:@(cat)];
        }
        // 记录清除时间点: 重启回载时同类的旧事件不再复活; 新事件仍会正常持久化。
        for (NSNumber *n in marked) self->_clearMarks[n] = @(nowMs);
        if (marked.count) [self _saveClearMarksLocked];
        // 仅清该类内存(落盘文件混所有类, 不动; 整体清空走 clearAll)
    });
}

- (NSArray<DHLogEntry *> *)snapshotNoiseMatching:(NSString *)keyword board:(NSInteger)board {
    if (board < 0 || board >= DHNoiseBoardCount) board = DHNoiseBoardCrypto;
    __block NSArray *src = nil;
    dispatch_sync(_queue, ^{ src = [self->_noiseBuckets[board] copy]; });
    if (!keyword || keyword.length == 0) return src;

    NSMutableArray *out = [NSMutableArray array];
    NSString *kw = [keyword lowercaseString];
    for (DHLogEntry *e in src) {
        BOOL hit = NO;
        if ([[e.algorithm lowercaseString] containsString:kw]) hit = YES;
        else if ([[e.operation lowercaseString] containsString:kw]) hit = YES;
        else if (e.detail && [[e.detail lowercaseString] containsString:kw]) hit = YES;
        else if (e.input && [[DHUTF8FromData(e.input) lowercaseString] containsString:kw]) hit = YES;
        else if (e.input && [[DHHexFromData(e.input) lowercaseString] containsString:kw]) hit = YES;
        else if (e.output && [[DHHexFromData(e.output) lowercaseString] containsString:kw]) hit = YES;
        if (hit) [out addObject:e];
    }
    return out;
}

- (NSUInteger)noiseCountForBoard:(NSInteger)board {
    if (board < 0 || board >= DHNoiseBoardCount) board = DHNoiseBoardCrypto;
    __block NSUInteger n;
    dispatch_sync(_queue, ^{ n = self->_noiseCount[board]; });
    return n;
}

- (void)clearNoiseForBoard:(NSInteger)board {
    if (board < 0 || board >= DHNoiseBoardCount) board = DHNoiseBoardCrypto;
    dispatch_async(_queue, ^{
        [self->_noiseBuckets[board] removeAllObjects];
        self->_noiseCount[board] = 0;
    });
}

- (NSDictionary *)processInfo {
    static NSDictionary *info = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSProcessInfo *pi = [NSProcessInfo processInfo];
        NSBundle *mb = [NSBundle mainBundle];
        char model[256] = {0}; size_t sz = sizeof(model);
        sysctlbyname("hw.machine", model, &sz, NULL, 0);
        NSString *appName = [mb objectForInfoDictionaryKey:@"CFBundleDisplayName"]
                          ?: [mb objectForInfoDictionaryKey:@"CFBundleName"] ?: @"";
        info = @{
            @"pid":             @(pi.processIdentifier),
            @"processName":     pi.processName ?: @"",
            @"bundleId":        mb.bundleIdentifier ?: @"",
            @"appName":         appName,
            @"systemVersion":   pi.operatingSystemVersionString ?: @"",
            @"deviceModel":     model[0] ? [NSString stringWithUTF8String:model] : @"",
            @"arch":            @(dh_cpu_arch()),
            @"physicalMemoryMB":@(pi.physicalMemory / (1024 * 1024)),
        };
    });
    return info;
}

- (NSArray<DHLogEntry *> *)snapshotMatching:(NSString *)keyword
                                   category:(NSInteger)categoryOrMinusOne
                               minInputSize:(NSUInteger)minBytes
                               maxInputSize:(NSUInteger)maxBytes {
    NSArray<DHLogEntry *> *base = [self snapshotMatching:keyword category:categoryOrMinusOne];
    if (minBytes == 0 && maxBytes == 0) return base;
    NSMutableArray *out = [NSMutableArray array];
    for (DHLogEntry *e in base) {
        NSUInteger inLen = e.input.length;
        if (minBytes > 0 && inLen < minBytes) continue;
        if (maxBytes > 0 && inLen > maxBytes) continue;
        [out addObject:e];
    }
    return out;
}

- (NSString *)exportTextForCategory:(NSInteger)cat {
    NSArray<DHLogEntry *> *entries = [self snapshotMatching:nil category:cat];   // 该类(或 -2 加密组)切片
    NSMutableString *out = [NSMutableString string];
    [out appendFormat:@"# IOSDecryptHub 日志导出  cat=%ld  共 %lu 条\n\n",
        (long)cat, (unsigned long)entries.count];
    for (DHLogEntry *e in entries) [out appendString:dh_entry_block(e)];
    return out;
}

@end

// =================== 工具函数 ===================
NSString *DHHexFromData(NSData *d) {
    if (!d || d.length == 0) return @"";
    NSMutableString *s = [NSMutableString stringWithCapacity:d.length * 2];
    const unsigned char *b = d.bytes;
    for (NSUInteger i = 0; i < d.length; i++) [s appendFormat:@"%02x", b[i]];
    return s;
}

NSData *DHDataFromHex(NSString *hex) {
    NSMutableData *d = [NSMutableData data];
    const char *s = hex.UTF8String;
    if (!s) return d;
    int hi = -1;
    for (; *s; s++) {
        int v;
        char c = *s;
        if      (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else continue;   // 跳过 0x / 空格 / 分隔符
        if (hi < 0) hi = v;
        else { uint8_t byte = (uint8_t)((hi << 4) | v); [d appendBytes:&byte length:1]; hi = -1; }
    }
    return d;
}

NSString *DHHexDumpFromData(NSData *d) {
    if (!d || d.length == 0) return @"";
    NSMutableString *s = [NSMutableString string];
    const unsigned char *b = d.bytes;
    NSUInteger len = d.length;
    for (NSUInteger off = 0; off < len; off += 16) {
        [s appendFormat:@"%06lx: ", (unsigned long)off];
        for (NSUInteger i = 0; i < 16; i++) {
            if (off + i < len) [s appendFormat:@"%02x ", b[off + i]];
            else               [s appendString:@"   "];
            if (i == 7) [s appendString:@" "];
        }
        [s appendString:@" |"];
        for (NSUInteger i = 0; i < 16; i++) {
            if (off + i < len) {
                unsigned char c = b[off + i];
                [s appendFormat:@"%c", (c >= 32 && c < 127) ? c : '.'];
            }
        }
        [s appendString:@"|\n"];
    }
    return s;
}

NSString *DHUTF8FromData(NSData *d) {
    if (!d || d.length == 0) return @"";
    NSString *s = [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding];
    return s ?: @"(非UTF-8)";
}

NSString *DHCallStackFiltered(void) {
    // 保留旧调用接口；命中线程只展开/编码原始 PC/SP，符号化在读取线程完成。
    int saved=errno;DHRawStack stack;dh_unwind_current(&stack);NSString *result=DHEncodeRawStack(&stack);errno=saved;return result;
}

NSString *DHTimestampNow(void) {
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tmv;
    if (!localtime_r(&tv.tv_sec, &tmv)) return @"";
    char buf[40];
    int n = snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d.%03d",
                     tmv.tm_year + 1900, tmv.tm_mon + 1, tmv.tm_mday,
                     tmv.tm_hour, tmv.tm_min, tmv.tm_sec, (int)(tv.tv_usec / 1000));
    if (n <= 0) return @"";
    return [[NSString alloc] initWithBytes:buf length:(NSUInteger)MIN(n, (int)sizeof(buf) - 1)
                                  encoding:NSUTF8StringEncoding] ?: @"";
}
