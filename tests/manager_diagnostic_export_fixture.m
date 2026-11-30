// Foundation/I/O are real. These UIKit doubles record controller decisions only;
// they neither render native UI nor reproduce SharingUI/CoreImage's iOS crash.
#import <Foundation/Foundation.h>
#include <sys/stat.h>
#include <unistd.h>

@class UIDocumentPickerViewController;
@protocol UIDocumentPickerDelegate <NSObject>
@optional
- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller;
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls;
@end
@interface NSIndexPath (OwnedTable)
@property(nonatomic,readonly) NSInteger row,section;
+ (instancetype)indexPathForRow:(NSInteger)row inSection:(NSInteger)section;
@end
@implementation NSIndexPath (OwnedTable)
- (NSInteger)row{return [self indexAtPosition:1];}
- (NSInteger)section{return [self indexAtPosition:0];}
+ (instancetype)indexPathForRow:(NSInteger)row inSection:(NSInteger)section{NSUInteger values[]={(NSUInteger)section,(NSUInteger)row};return [self indexPathWithIndexes:values length:2];}
@end
@interface UITableView : NSObject
@property(nonatomic) NSUInteger reloadCount;
- (void)reloadData;
- (void)deselectRowAtIndexPath:(NSIndexPath *)path animated:(BOOL)animated;
- (id)cellForRowAtIndexPath:(NSIndexPath *)path;
@end
@implementation UITableView
- (void)reloadData{_reloadCount++;}
- (void)deselectRowAtIndexPath:(__unused NSIndexPath *)path animated:(__unused BOOL)animated{}
- (id)cellForRowAtIndexPath:(__unused NSIndexPath *)path{return self;}
@end
@interface UIViewController : NSObject
@property(nonatomic,strong) id presentedViewController;
- (void)presentViewController:(id)controller animated:(BOOL)animated completion:(void (^)(void))completion;
- (void)dismissViewControllerAnimated:(BOOL)animated completion:(void (^)(void))completion;
@end
@implementation UIViewController
- (void)presentViewController:(id)controller animated:(__unused BOOL)animated completion:(void (^)(void))completion{_presentedViewController=controller;if(completion)completion();}
- (void)dismissViewControllerAnimated:(__unused BOOL)animated completion:(void (^)(void))completion{_presentedViewController=nil;if(completion)completion();}
@end
@interface UIPopoverPresentationController:NSObject
@property(nonatomic,strong) id sourceView;
@end
@implementation UIPopoverPresentationController @end
static NSUInteger legacyShares,pickers;
@interface UIActivityViewController:UIViewController
@property(nonatomic,strong) NSArray *items;
@property(nonatomic,strong) UIPopoverPresentationController *popoverPresentationController;
- (instancetype)initWithActivityItems:(NSArray *)items applicationActivities:(id)activities;
@end
@implementation UIActivityViewController
- (instancetype)initWithActivityItems:(NSArray *)items applicationActivities:(__unused id)activities{if((self=[super init])){legacyShares++;_items=items;_popoverPresentationController=[UIPopoverPresentationController new];}return self;}
@end
@interface UIDocumentPickerViewController:UIViewController
@property(nonatomic,weak) id<UIDocumentPickerDelegate> delegate;
@property(nonatomic,strong) NSArray<NSURL *> *exportingURLs;
@property(nonatomic) BOOL asCopy;
- (instancetype)initForExportingURLs:(NSArray<NSURL *> *)urls asCopy:(BOOL)copy;
@end
@implementation UIDocumentPickerViewController
- (instancetype)initForExportingURLs:(NSArray<NSURL *> *)urls asCopy:(BOOL)copy{if((self=[super init])){pickers++;_exportingURLs=urls;_asCopy=copy;}return self;}
@end
enum {UIAlertControllerStyleAlert,UIAlertActionStyleCancel};
@interface UIAlertAction:NSObject
+ (instancetype)actionWithTitle:(NSString *)title style:(NSInteger)style handler:(void (^)(id))handler;
@end
@implementation UIAlertAction
+ (instancetype)actionWithTitle:(__unused NSString *)title style:(__unused NSInteger)style handler:(__unused void (^)(id))handler{return [self new];}
@end
@interface UIAlertController:UIViewController
@property(nonatomic,copy) NSString *title,*message;
+ (instancetype)alertControllerWithTitle:(NSString *)title message:(NSString *)message preferredStyle:(NSInteger)style;
- (void)addAction:(UIAlertAction *)action;
@end
@implementation UIAlertController
+ (instancetype)alertControllerWithTitle:(NSString *)title message:(NSString *)message preferredStyle:(__unused NSInteger)style{UIAlertController *result=[self new];result.title=title;result.message=message;return result;}
- (void)addAction:(__unused UIAlertAction *)action{}
@end
@interface UIPasteboard:NSObject
@property(nonatomic,copy) NSString *string;
+ (instancetype)generalPasteboard;
@end
@implementation UIPasteboard
+ (instancetype)generalPasteboard{static UIPasteboard *p;static dispatch_once_t once;dispatch_once(&once,^{p=[self new];});return p;}
@end
static NSString *announcement;
static const int UIAccessibilityAnnouncementNotification=1;
static void UIAccessibilityPostNotification(__unused int kind,NSString *message){announcement=message;}
static NSDictionary *DHReadEngineMeta(void){return @{@"version":@"2.0.0"};}
static NSString *ownedTemporaryDirectory;
static NSString *fixtureTemporaryDirectory(void){return ownedTemporaryDirectory;}

@interface DHStatusViewController:UIViewController<UIDocumentPickerDelegate>{
@public
    NSDictionary *_status;NSArray *_addresses;NSString *_error;
    NSURL *_diagnosticURL;UIDocumentPickerViewController *_diagnosticPicker;NSString *_diagnosticMessage;
}
@property(nonatomic,strong) UITableView *tableView;
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)path;
@end
@implementation DHStatusViewController
#define NSTemporaryDirectory fixtureTemporaryDirectory
#include "manager_diagnostic_production.inc.m"
#undef NSTemporaryDirectory
@end

static NSMutableArray *checks;
static void check(NSString *name,BOOL pass){[checks addObject:@{@"name":name,@"pass":@(pass)}];}
static DHStatusViewController *controller(NSDictionary *status){DHStatusViewController *c=[DHStatusViewController new];c.tableView=[UITableView new];c->_status=status;c->_addresses=@[];return c;}
static void tap(DHStatusViewController *c){[c tableView:c.tableView didSelectRowAtIndexPath:[NSIndexPath indexPathForRow:1 inSection:2]];}
static BOOL sameFileBytes(NSURL *url,NSData *bytes){return [[NSData dataWithContentsOfURL:url] isEqual:bytes];}

int main(int argc,const char *argv[]){@autoreleasepool{
    if(argc!=2 || geteuid()==0)return 64;
    NSString *root=@(argv[1]);
    if(![root hasPrefix:@"/tmp/idh-manager-diagnostic-"] && ![root hasPrefix:@"/private/tmp/idh-manager-diagnostic-"])return 65;
    NSFileManager *fm=NSFileManager.defaultManager;
    if(![fm createDirectoryAtPath:root withIntermediateDirectories:YES attributes:nil error:NULL])return 65;
    NSString *resolved=root.stringByResolvingSymlinksInPath;
    NSString *prefix=[[@"/tmp" stringByResolvingSymlinksInPath] stringByAppendingPathComponent:@"idh-manager-diagnostic-"];
    if(![resolved hasPrefix:prefix]){fprintf(stderr,"REFUSED non-owned temporary root: root=%s resolved=%s prefix=%s\n",root.UTF8String,resolved.UTF8String,prefix.UTF8String);return 65;}
    ownedTemporaryDirectory=[resolved stringByAppendingPathComponent:@"owned-staging"];
    if(![fm createDirectoryAtPath:ownedTemporaryDirectory withIntermediateDirectories:YES attributes:nil error:NULL])return 65;
    checks=[NSMutableArray new];
    NSDictionary *status=@{@"ok":@YES,@"apiStatus":@"listening",@"remoteListen":@NO,@"modeEnabled":@YES,
        @"agents":@{@"owned.demo":@{@"bundleId":@"owned.demo",@"pid":@230028,@"processGeneration":@"11111111-2222-3333-4444-555555555555"}}};
    NSData *statusBefore=[NSJSONSerialization dataWithJSONObject:status options:NSJSONWritingSortedKeys error:NULL];
    DHStatusViewController *c=controller(status);tap(c);
    BOOL safeRoute=[c.presentedViewController isKindOfClass:UIDocumentPickerViewController.class];
    check(@"tap uses native file export, never enumerates sharing activities",safeRoute && legacyShares==0 && pickers==1);
    if(safeRoute){
        UIDocumentPickerViewController *p=c.presentedViewController;NSURL *source=p.exportingURLs.firstObject;
        NSData *original=[NSData dataWithContentsOfURL:source];NSDictionary *report=[NSJSONSerialization JSONObjectWithData:original options:0 error:NULL];
        check(@"actual atomic JSON contains the unchanged status/error/version snapshot",[report[@"deviceStatus"] isEqual:status] && [report[@"readError"] isEqual:@""] && [report[@"installedVersion"] isEqual:@"2.0.0"]);
        check(@"pending source is owned, retained, and copy-export delegate is bound",[source.path.stringByDeletingLastPathComponent isEqual:ownedTemporaryDirectory] && [source.lastPathComponent hasPrefix:@"IDH-device-status-"] && p.asCopy && p.delegate==c && [c->_diagnosticURL isEqual:source]);
        UIDocumentPickerViewController *foreign=[UIDocumentPickerViewController new];
        [c documentPickerWasCancelled:foreign];
        check(@"foreign picker callback cannot clear the active owned export",c->_diagnosticPicker==p && sameFileBytes(source,original));
        tap(c);check(@"repeated tap cannot replace the pending export",pickers==1 && sameFileBytes(source,original));
        [c documentPickerWasCancelled:p];
        check(@"cancel removes only pending source and presents an honest receipt",![fm fileExistsAtPath:source.path] && !c->_diagnosticURL && !c->_diagnosticPicker && [c->_diagnosticMessage containsString:@"取消"]);
        [c documentPickerWasCancelled:p];check(@"late duplicate cancellation is inert",!c->_diagnosticURL && pickers==1);
        tap(c);p=c.presentedViewController;source=p.exportingURLs.firstObject;original=[NSData dataWithContentsOfURL:source];
        NSURL *destination=[NSURL fileURLWithPath:[resolved stringByAppendingPathComponent:@"owned-destination.json"]];
        // UIKit copy completion is a seam: only this owned destination is copied.
        BOOL copied=[fm copyItemAtURL:source toURL:destination error:NULL];
        [c documentPicker:p didPickDocumentsAtURLs:@[destination]];
        check(@"successful callback preserves destination and cleans source",copied && sameFileBytes(destination,original) && ![fm fileExistsAtPath:source.path] && !c->_diagnosticURL && [c->_diagnosticMessage containsString:@"已导出"]);
        [c documentPicker:p didPickDocumentsAtURLs:@[destination]];
        check(@"late duplicate success cannot mutate the exported file",sameFileBytes(destination,original));
        tap(c);p=c.presentedViewController;source=p.exportingURLs.firstObject;
        [c documentPicker:p didPickDocumentsAtURLs:@[]];
        check(@"empty completion reports failure and removes owned staging",![fm fileExistsAtPath:source.path] && [c.presentedViewController isKindOfClass:UIAlertController.class] && [c->_diagnosticMessage containsString:@"未收到"]);
        tap(c);p=c.presentedViewController;source=p.exportingURLs.firstObject;
        BOOL preRemoved=[fm removeItemAtURL:source error:NULL];[c documentPickerWasCancelled:p];
        check(@"already removed source is not falsely reported as cleanup failure",preRemoved && [c->_diagnosticMessage containsString:@"取消"] && ![c->_diagnosticMessage containsString:@"失败"]);
        tap(c);p=c.presentedViewController;source=p.exportingURLs.firstObject;
        chmod(ownedTemporaryDirectory.fileSystemRepresentation,0555);[c documentPickerWasCancelled:p];
        check(@"real cleanup permission failure is explicit and does not touch destination",[fm fileExistsAtPath:source.path] && [c->_diagnosticMessage containsString:@"清理失败"] && [c.presentedViewController isKindOfClass:UIAlertController.class] && [fm fileExistsAtPath:destination.path]);
        chmod(ownedTemporaryDirectory.fileSystemRepresentation,0755);[fm removeItemAtURL:source error:NULL];
        NSString *good=ownedTemporaryDirectory;
        NSString *denied=[resolved stringByAppendingPathComponent:@"owned-readonly"];
        [fm createDirectoryAtPath:denied withIntermediateDirectories:NO attributes:nil error:NULL];chmod(denied.fileSystemRepresentation,0555);ownedTemporaryDirectory=denied;
        NSUInteger prior=pickers;DHStatusViewController *failure=controller(status);tap(failure);
        check(@"real non-root permission denial is visible and never opens picker",pickers==prior && [failure.presentedViewController isKindOfClass:UIAlertController.class] && failure->_diagnosticMessage.length && !failure->_diagnosticURL && [fm contentsOfDirectoryAtPath:denied error:NULL].count==0);
        ownedTemporaryDirectory=nil;failure=controller(status);tap(failure);
        check(@"missing temporary directory is a visible failure",pickers==prior && [failure.presentedViewController isKindOfClass:UIAlertController.class] && !failure->_diagnosticURL);
        ownedTemporaryDirectory=good;failure=controller(@{@"notJSON":[NSData dataWithBytes:"OWNED" length:5]});tap(failure);
        check(@"non-JSON snapshot is reported, not shared or silently discarded",pickers==prior && [failure.presentedViewController isKindOfClass:UIAlertController.class] && !failure->_diagnosticURL);
        failure=controller(nil);tap(failure);check(@"no status cannot export or mutate state",pickers==prior && !failure.presentedViewController);
        failure=controller(status);failure->_error=@"owned stale status";tap(failure);p=failure.presentedViewController;source=p.exportingURLs.firstObject;
        report=[NSJSONSerialization JSONObjectWithData:[NSData dataWithContentsOfURL:source] options:0 error:NULL];
        check(@"last confirmed snapshot keeps its actual read error",[report[@"readError"] isEqual:@"owned stale status"]);
        [failure documentPickerWasCancelled:p];
        check(@"all normal terminal paths clean only their owned source files",[fm contentsOfDirectoryAtPath:good error:NULL].count==0 && [fm fileExistsAtPath:destination.path]);
    }
    check(@"diagnostic operation never mutates the status snapshot",[[NSJSONSerialization dataWithJSONObject:status options:NSJSONWritingSortedKeys error:NULL] isEqual:statusBefore]);
    BOOL pass=YES;for(NSDictionary *row in checks)if(![row[@"pass"] boolValue])pass=NO;
    NSDictionary *result=@{@"pass":@(pass),@"euid":@(geteuid()),@"checks":checks,@"legacyShares":@(legacyShares),@"pickers":@(pickers),@"announcement":announcement?:@"",
        @"boundary":@"real production handler and Foundation I/O; UIKit presentation/delegates are controlled doubles, not physical crash or rendering proof"};
    NSData *json=[NSJSONSerialization dataWithJSONObject:result options:NSJSONWritingSortedKeys error:NULL];fwrite(json.bytes,1,json.length,stdout);putchar(10);return pass?0:1;
}}
