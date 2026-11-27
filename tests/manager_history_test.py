"""Execute production Manager catalog/load methods with a controlled IPC peer.

Foundation-only seams replace UIKit rendering, not the request or state machine.
Actual phone UI and stored-history acceptance is recorded separately.
"""
from pathlib import Path
import re, subprocess, sys, tempfile

if sys.platform != 'darwin':
    print('SKIP: Manager history execution fixture requires macOS Foundation')
    raise SystemExit(0)
root = Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parent.parent
history = (root/'app/DHSessionViewController.m').read_text(encoding='utf-8')
catalog = (root/'app/DHRootViewController.m').read_text(encoding='utf-8')
def method(source, signature):
    start = source.index(signature)
    following = re.search(r'^[-+] \(', source[start+1:], re.M)
    return source[start:start+1+following.start()] if following else source[start:source.rindex('@end')]

modern = '- (void)loadPageBefore:' in history
grouping = '- (void)rebuildVisibleEvents {' in history
loader = method(history, '- (void)loadPageBefore:' if modern else '- (void)refresh {')
loader += method(history, '- (void)rebuildVisibleEvents {') if grouping else '\n- (void)rebuildVisibleEvents {}\n'
catalog_methods = method(catalog, '- (void)reload {')
if '- (NSArray<DHAppInfo *> *)catalogIncludingHistory' in catalog:
    catalog_methods += method(catalog, '- (NSArray<DHAppInfo *> *)catalogIncludingHistory')
model = (root/'app/DHAppHistoryModel.h').read_text(encoding='utf-8') if modern else ''
prefix = r'''
#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dispatch/dispatch.h>
#include <stdio.h>
@interface DHAppInfo : NSObject
@property(copy) NSString *bundleID;
@property(copy) NSString *name;
@property BOOL historyOnly;
@end
@implementation DHAppInfo @end
@interface FixtureTable : NSObject
@property NSUInteger reloadCount;
- (void)reloadData;
@end
@implementation FixtureTable
- (void)reloadData { self.reloadCount++; }
@end
static NSArray *DHInstalledApps(void) {
 DHAppInfo *live=[DHAppInfo new];live.bundleID=@"live";live.name=@"Real name";
 return @[live];
}
static NSSet *DHReadEnabledBundles(void) { return [NSSet set]; }
@interface CatalogFixture : NSObject
@property(copy) NSArray *allApps;
@property(copy) NSArray *installedApps;
@property(copy) NSArray *recordedApps;
@property(strong) NSMutableSet *enabled;
@property(strong) FixtureTable *tableView;
- (void)refreshUpdateDot;
- (void)refreshInjectedStatus;
- (void)rebuild;
@end
@implementation CatalogFixture
- (void)refreshUpdateDot {}
- (void)refreshInjectedStatus {}
- (void)rebuild {}
'''
transport = r'''
@end
static NSMutableArray *requests;
static BOOL failRead;
static NSDictionary *IDHSessionRequest(NSDictionary *request) {
 if([request[@"action"] isEqual:@"status"])return @{@"ok":@YES,@"sessions":@[],@"summary":@{@"bundleId":@"gone",@"count":@210}};
 [requests addObject:request];
 if(failRead)return @{@"ok":@NO,@"error":@"storage_error"};
 BOOL older=[request[@"arguments"][@"before"] unsignedLongLongValue]>0;
 return @{@"ok":@YES,@"events":@[@{@"seq":older?@11:@21,@"inputHex":@"0102"},@{@"seq":older?@12:@22,@"outputHex":@"0304"}],
 @"oldestSeq":older?@11:@21,@"latestSeq":older?@12:@22,@"hasOlder":@(!older),@"summary":@{@"bundleId":@"gone",@"count":@210}};
}
@interface HistoryFixture : NSObject {
@public
 NSString *_bundleId;NSDictionary *_status;NSDictionary *_session;NSDictionary *_page;
 NSArray *_events;NSString *_selected;NSNumber *_before;NSMutableArray *_newerCursors;
 NSArray *_visibleEvents;BOOL _showToolProbes;NSUInteger _toolProbeCount;
 dispatch_queue_t _requests;BOOL _loading;BOOL _working;BOOL _paused;NSString *_errorText;
}
@property(strong) FixtureTable *tableView;
- (void)updateControls;
- (void)rebuildVisibleEvents;
@end
@implementation HistoryFixture
- (instancetype)init { if((self=[super init])){_bundleId=@"gone";_events=@[];_newerCursors=[NSMutableArray array];_requests=dispatch_queue_create("owned.history.fixture",0);self.tableView=[FixtureTable new];}return self; }
- (void)updateControls {}
'''
transport += '#define POSITION ' + ('1' if 'DHHistoryPagePosition' in model else '0') + '\n'
main = r'''
@end
static BOOL settle(HistoryFixture *c) {
 CFAbsoluteTime end=CFAbsoluteTimeGetCurrent()+3;
 while(c->_loading && CFAbsoluteTimeGetCurrent()<end)CFRunLoopRunInMode(kCFRunLoopDefaultMode,0.005,false);
 return !c->_loading;
}
int main(void){@autoreleasepool{
 requests=[NSMutableArray array];CatalogFixture *catalog=[CatalogFixture new];catalog.tableView=[FixtureTable new];
 catalog.recordedApps=@[@{@"bundleId":@"live",@"count":@5},@{@"bundleId":@"gone",@"count":@210},@{@"bundleId":@"empty",@"count":@0}];
 [catalog reload];
 BOOL selectable=catalog.allApps.count==2 && [catalog.allApps[1] historyOnly] && [[catalog.allApps[1] bundleID] isEqual:@"gone"] && [[catalog.allApps[0] name] isEqual:@"Real name"];
 HistoryFixture *c=[HistoryFixture new];
 BOOL history=NO,requestBounded=NO,failureAtomic=NO,paging=NO,pageGuards=NO,stablePoll=NO,probeGrouping=NO;
#if MODERN
 [c loadPageBefore:nil navigation:0];
#else
 [c refresh];
#endif
 BOOL finished=settle(c);
 history=finished && c->_events.count==2 && [c->_events[0][@"inputHex"] isEqual:@"0102"];
 NSUInteger renders=c.tableView.reloadCount;
#if MODERN
 [c loadPageBefore:nil navigation:0];
#else
 [c refresh];
#endif
 settle(c);stablePoll=c.tableView.reloadCount==renders;
#if MODERN
 history=finished && c->_events.count==2 && [c->_events[1][@"inputHex"] isEqual:@"0102"];
 NSDictionary *request=requests.firstObject;
 requestBounded=[request[@"tool"] isEqual:@"read_app_events"] && [request[@"arguments"][@"bundle_id"] isEqual:@"gone"] && [request[@"arguments"][@"limit"] isEqual:@100] && !request[@"arguments"][@"before"];
 NSArray *saved=c->_events;failRead=YES;[c loadPageBefore:@21 navigation:1];settle(c);
 failureAtomic=[c->_events isEqual:saved] && !c->_before && !c->_newerCursors.count && c->_errorText.length>0;
 failRead=NO;[c loadPageBefore:@21 navigation:1];settle(c);
 paging=[c->_before isEqual:@21] && c->_newerCursors.count==1 && [c->_events.firstObject[@"seq"] isEqual:@12];
 [c loadPageBefore:nil navigation:-1];settle(c);
 paging &= !c->_before && !c->_newerCursors.count && [c->_events.firstObject[@"seq"] isEqual:@22];
 c->_paused=YES;[c loadPageBefore:nil navigation:-2];settle(c);paging &= !c->_paused;
 NSMutableDictionary *bad=[c->_page mutableCopy];bad[@"summary"]=@{@"bundleId":@"different"};
 pageGuards=!DHHistoryPageIsValid(bad,@"gone");bad=[c->_page mutableCopy];bad[@"events"]=@[@{@"seq":@0}];pageGuards &= !DHHistoryPageIsValid(bad,@"gone");
 pageGuards &= DHHistoryOlderCursor(c->_page).unsignedLongLongValue==21 && !DHHistoryReadRequest(@"gone",@0)[@"arguments"][@"before"];
 for(NSNumber *seq in @[@(-1),@YES,@1.5,@9007199254740992.0]){bad=[c->_page mutableCopy];bad[@"events"]=@[@{@"seq":seq}];pageGuards &= !DHHistoryPageIsValid(bad,@"gone");}
 bad=[c->_page mutableCopy];bad[@"ok"]=@1;pageGuards &= !DHHistoryPageIsValid(bad,@"gone");
 bad=[c->_page mutableCopy];bad[@"oldestSeq"]=@20;pageGuards &= !DHHistoryPageIsValid(bad,@"gone");
#endif
 #if GROUPING
 NSDictionary *probe=@{@"seq":@99,@"category":@6,@"algorithm":@"SOCKET",@"operation":@"connect",@"detail":@"fd=9 127.0.0.1:8088 result=ok"};
 NSDictionary *business=@{@"seq":@100,@"category":@6,@"algorithm":@"SOCKET",@"operation":@"connect",@"detail":@"fd=9 127.0.0.1:18080 result=ok"};
 NSArray *raw=@[probe,business];c->_events=raw;c->_showToolProbes=NO;[c rebuildVisibleEvents];
 probeGrouping=c->_events==raw && c->_visibleEvents.count==1 && c->_toolProbeCount==1 && [c->_visibleEvents[0] isEqual:business];
 c->_showToolProbes=YES;[c rebuildVisibleEvents];probeGrouping &= c->_visibleEvents.count==2 && [c->_events isEqual:raw];
 probeGrouping &= DHHistoryIsToolProbe(@{@"category":@5,@"algorithm":@"stat",@"detail":@"/var/jb/usr/lib/IOSDecryptHub/config/enabledBundles.plist"});
 probeGrouping &= !DHHistoryIsToolProbe(@{@"category":@5,@"algorithm":@"stat",@"detail":@"/var/jb/usr/lib/IOSDecryptHub/config-other"});
 #endif
 BOOL pagePosition=NO;
 #if POSITION
 NSDictionary *positionPage=@{@"events":@[@{}],@"oldestSeq":@100,@"latestSeq":@199};
 pagePosition=[DHHistoryPagePosition(positionPage,2) isEqual:@"第2页 · #100–#199"] && [DHHistoryPagePosition(@{@"events":@[]},0) isEqual:@"第1页 · 暂无记录"];
 #endif
 NSDictionary *facts=@{@"recordedOnlyAppSelectable":@(selectable),@"readsEventsWithoutSessionOrAgent":@(history),@"requestIsReadOnlyAndBounded":@(requestBounded),@"failedNavigationKeepsPageAndCursor":@(failureAtomic),@"olderNewerLatestNavigation":@(paging),@"wrongBundleAndInvalidSequenceRejected":@(pageGuards),@"unchangedPollDoesNotRedraw":@(stablePoll),@"probeGroupingPreservesRawRecords":@(probeGrouping),@"rawPagePositionIndependentOfDisplay":@(pagePosition)};
 NSData *data=[NSJSONSerialization dataWithJSONObject:facts options:NSJSONWritingSortedKeys error:NULL];fwrite(data.bytes,1,data.length,stdout);putchar(10);
 return selectable&&history&&requestBounded&&failureAtomic&&paging&&pageGuards&&stablePoll&&probeGrouping&&pagePosition?0:1;
}}
'''
with tempfile.TemporaryDirectory(prefix='idh-manager-history-') as temp:
    folder=Path(temp);source=folder/'probe.m';binary=folder/'probe'
    source.write_text(prefix+catalog_methods+transport+model+loader+main,encoding='utf-8')
    subprocess.run(['xcrun','clang','-fobjc-arc','-fblocks','-Wall','-Wextra','-Werror',
                    '-DMODERN='+str(int(modern)),'-DGROUPING='+str(int(grouping)),'-framework','Foundation','-framework','CoreFoundation',
                    str(source),'-o',str(binary)],check=True)
    raise SystemExit(subprocess.run([str(binary)]).returncode)
