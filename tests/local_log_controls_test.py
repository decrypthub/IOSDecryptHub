# Execute actual production group/control methods with isolated buffers.
# Queue scheduling and clear-mark disk writes are explicit seams; no user data.
from pathlib import Path
from capability_source import read_capability_source
import re
import subprocess
import tempfile
import sys

if sys.platform != "darwin":
    print("SKIP: local log controls fixture needs macOS Foundation")
    raise SystemExit(0)

root = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
header = (root / "src/core/log_store.h").read_text(encoding="utf-8")
store = (root / "src/core/log_store.m").read_text(encoding="utf-8")
http = (root / "src/server/http_server.m").read_text(encoding="utf-8")
mcp = read_capability_source(root)


def extract(text, signature):
    start = text.index(signature)
    end = re.search(r"^}", text[start:], re.M)
    assert end, signature
    return text[start:start + end.end()] + "\n"


enums = header[header.index("typedef NS_ENUM"):header.index("// 单条日志")]
optional = extract(http, "static BOOL parse_local_category(") if "static BOOL parse_local_category(" in http else ""
methods = extract(store, "- (NSArray<DHLogEntry *> *)_categorySliceLocked:") + extract(store, "- (void)clearCategory:")
methods += extract(store, "- (void)clearMemoryEvents {") + extract(store, "- (void)clearMemoryEventsForCategory:")
functions = optional + extract(http, "static void handle_clear(") + extract(http, "static void handle_pause(")
functions += extract(mcp, "static NSInteger category_from_string(")
functions += extract(mcp, "static NSDictionary *tool_set_pause(") + extract(mcp, "static NSDictionary *tool_clear_events(")

source_text = r'''
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#include <sys/time.h>
#include <string.h>
''' + enums + r'''
#define dispatch_async(q,...) (__VA_ARGS__)()
@interface DHLogEntry : NSObject
@property(nonatomic,assign) uint64_t seq;
@property(nonatomic,assign) DHCategory category;
@end
@implementation DHLogEntry @end
static id shared;
@interface DHLogStore : NSObject { @public
 NSMutableArray<DHLogEntry *> *_buckets[9]; NSUInteger _categoryCounts[9];
 NSMutableDictionary *_clearMarks; void *_queue;
}
@property(nonatomic,assign) BOOL paused;
@property(nonatomic,assign) NSUInteger writes,markWrites;
@property(nonatomic,strong) NSMutableSet *pausedCategories;
+ (instancetype)shared;
- (void)setPaused:(BOOL)paused forCategory:(DHCategory)category;
- (void)clearAll;
- (void)clearCategory:(NSInteger)cat;
- (void)clearMemoryEvents;
- (void)clearMemoryEventsForCategory:(NSInteger)category;
- (void)_saveClearMarksLocked;
- (NSArray *)_mergedAllLocked;
@end
@implementation DHLogStore
+ (instancetype)shared {return shared;}
- (instancetype)init {if((self=[super init])){_clearMarks=[NSMutableDictionary new];_pausedCategories=[NSMutableSet new];for(int c=0;c<9;c++){DHLogEntry *e=[DHLogEntry new];e.seq=c+1;e.category=c;_buckets[c]=[NSMutableArray arrayWithObject:e];_categoryCounts[c]=1;}}return self;}
- (void)setPaused:(BOOL)p forCategory:(DHCategory)c {self.writes++;if(p)[self.pausedCategories addObject:@(c)];else[self.pausedCategories removeObject:@(c)];}
- (void)clearAll {self.writes++;for(int c=0;c<9;c++)[_buckets[c] removeAllObjects];}
- (void)_saveClearMarksLocked {self.markWrites++;}
- (NSArray *)_mergedAllLocked {NSMutableArray *all=[NSMutableArray new];for(int c=0;c<9;c++)[all addObjectsFromArray:_buckets[c]];return all;}
''' + methods + r'''
@end
static DHLogStore *reset(void){shared=[DHLogStore new];return shared;}
static int status;static NSDictionary *response;
static void send_json(int fd,int code,NSDictionary *data){(void)fd;status=code;response=data;}
static NSDictionary *tool_ok(NSDictionary *d){return @{@"isError":@NO,@"data":d};}
static NSDictionary *tool_err(NSString *s){return @{@"isError":@YES,@"error":s};}
static NSInteger dh_log_category_count(void){return 9;}
static const char *dh_log_category_name(NSInteger c){static const char *names[]={"digest","hmac","sym","asym","file","sys","net","keychain","other"};return names[c];}
''' + functions + r'''
int main(void){@autoreleasepool{
 DHLogStore *s=reset();NSArray *read=[s _categorySliceLocked:-2];
 BOOL kdfRead=read.count==5 && ((DHLogEntry *)read.lastObject).category==DHCategoryOther;
 handle_pause(0,@{@"cat":@"-2",@"paused":@"1"});BOOL pause=status==200 && [s.pausedCategories isEqual:[NSSet setWithArray:@[@0,@1,@2,@3,@8]]];
 handle_pause(0,@{@"cat":@"-2",@"paused":@"0"});pause &= s.pausedCategories.count==0;
 s=reset();[s clearCategory:-2];BOOL clear=[s _mergedAllLocked].count==4 && s->_buckets[8].count==0 && s->_clearMarks.count==5 && s.markWrites==1;
 BOOL other=YES;for(int c=4;c<8;c++)other &= s->_buckets[c].count==1 && s->_categoryCounts[c]==1;
 s=reset();handle_clear(0,@{@"cat":@"not-a-category"});BOOL badHttpClear=status==400 && [s _mergedAllLocked].count==9 && !s.markWrites;
 s=reset();handle_pause(0,@{@"cat":@"bad",@"paused":@"1"});BOOL badHttpPause=status==400 && !s.writes && !s.paused;
 s=reset();handle_pause(0,@{@"cat":@"0",@"paused":@"bad"});BOOL badHttpBool=status==400 && !s.writes && !s.paused;
 s=reset();NSDictionary *r=tool_clear_events(@{@"category":@4});BOOL badMcpClear=[r[@"isError"] boolValue] && [s _mergedAllLocked].count==9 && !s.writes;
 s=reset();r=tool_set_pause(@{@"category":@4,@"paused":@YES});BOOL badMcpCategory=[r[@"isError"] boolValue] && !s.paused && !s.writes;
 s=reset();r=tool_set_pause(@{@"paused":@1});BOOL badMcpBool=[r[@"isError"] boolValue] && !s.paused;
 s=reset();r=tool_set_pause(@{@"category":@"other",@"paused":@YES});BOOL valid=!([r[@"isError"] boolValue]) && [s.pausedCategories containsObject:@8];
 r=tool_clear_events(@{@"category":@"other"});valid &= !([r[@"isError"] boolValue]) && [s _mergedAllLocked].count==8 && s->_buckets[0].count==1;
 BOOL categoryMemoryOnly=!s.markWrites && s->_clearMarks.count==0;
 s=reset();r=tool_clear_events(@{});BOOL allMemoryOnly=!([r[@"isError"] boolValue]) && [s _mergedAllLocked].count==0 && !s.markWrites && !s.writes && s->_clearMarks.count==0;
 NSDictionary *facts=@{@"category8VisibleInCryptoOtherGroup":@(kdfRead),@"pauseAndResumeUseSameFiveCategories":@(pause),@"clearAndReadUseSameFiveCategories":@(clear),@"fileSystemNetworkKeychainPreserved":@(other),@"invalidHttpClearCannotDelete":@(badHttpClear),@"invalidHttpPauseCannotChangeState":@(badHttpPause),@"invalidHttpFlagCannotChangeState":@(badHttpBool),@"invalidMcpCategoryCannotClearAll":@(badMcpClear),@"invalidMcpCategoryCannotPauseAll":@(badMcpCategory),@"numericMcpFlagRejected":@(badMcpBool),@"validCanonicalMcpStillWorks":@(valid),@"domainCategoryClearDoesNotWritePersistentMarks":@(categoryMemoryOnly),@"domainDefaultClearIsMemoryOnly":@(allMemoryOnly)};
 NSData *b=[NSJSONSerialization dataWithJSONObject:facts options:NSJSONWritingSortedKeys error:NULL];fwrite(b.bytes,1,b.length,stdout);putchar(10);for(NSNumber *v in facts.allValues)if(!v.boolValue)return 1;return 0;
}}
'''

with tempfile.TemporaryDirectory(prefix="idh-local-controls-") as temp:
    source = Path(temp) / "fixture.m"
    binary = Path(temp) / "fixture"
    source.write_text(source_text, encoding="utf-8")
    subprocess.run(["xcrun", "clang", "-fobjc-arc", "-fblocks", "-Werror", "-framework", "Foundation", str(source), "-o", str(binary)], check=True)
    raise SystemExit(subprocess.run([str(binary)]).returncode)
