// Manager is a local device client, not an analysis workbench.
#import "DHRootViewController.h"
#import "DHAppStatusViewController.h"
#import "DHDeviceClient.h"
#import "DHManagerState.h"
#import "../src/session/idh_session_ipc.h"
#import "DHSettingsViewController.h"
#import "DHAppEnumerator.h"

@interface DHRootViewController () <UISearchResultsUpdating>
@end
@implementation DHRootViewController {
    NSArray<NSDictionary *> *_apps;
    NSArray<NSDictionary *> *_visible;
    NSSet<NSString *> *_scope;
    NSDictionary *_agents;
    UISearchController *_search;
    UISegmentedControl *_filter;
    dispatch_queue_t _requests;
    NSTimer *_timer;
    NSMutableSet<NSString *> *_saving;
    NSString *_error;
    BOOL _loading;
    BOOL _loaded;
    NSUInteger _epoch;
}
- (void)viewDidLoad {
    [super viewDidLoad];
    _apps=@[]; _visible=@[]; _scope=[NSSet set]; _agents=@{}; _saving=[NSMutableSet set];
    _requests=dispatch_queue_create("com.iosdecrypthub.manager.apps", DISPATCH_QUEUE_SERIAL);
    self.title=@"应用";
    self.tableView.rowHeight=UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight=72;
    self.tableView.keyboardDismissMode=UIScrollViewKeyboardDismissModeOnDrag;
    _filter=[[UISegmentedControl alloc] initWithItems:@[@"全部",@"已启用"]];
    _filter.selectedSegmentIndex=0;
    [_filter addTarget:self action:@selector(filterChanged) forControlEvents:UIControlEventValueChanged];
    self.navigationItem.titleView=_filter;
    self.navigationItem.rightBarButtonItem=[[UIBarButtonItem alloc] initWithImage:[UIImage systemImageNamed:@"gearshape"] style:UIBarButtonItemStylePlain target:self action:@selector(openSettings)];
    _search=[[UISearchController alloc] initWithSearchResultsController:nil];
    _search.searchResultsUpdater=self; _search.obscuresBackgroundDuringPresentation=NO;
    _search.searchBar.placeholder=@"搜索应用名称或 Bundle ID";
    self.navigationItem.searchController=_search; self.navigationItem.hidesSearchBarWhenScrolling=NO;
    self.definesPresentationContext=YES;
    self.refreshControl=[UIRefreshControl new];
    [self.refreshControl addTarget:self action:@selector(refresh) forControlEvents:UIControlEventValueChanged];
}
- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated]; [self refresh];
    __weak typeof(self) weakSelf=self;
    _timer=[NSTimer scheduledTimerWithTimeInterval:4 repeats:YES block:^(__unused NSTimer *t){[weakSelf refresh];}];
}
- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated]; [_timer invalidate]; _timer=nil;
}
- (void)openSettings {
    [self.navigationController pushViewController:[[DHSettingsViewController alloc] initWithStyle:UITableViewStyleInsetGrouped] animated:YES];
}
- (void)refresh {
    if (_loading || _saving.count) return;
    _loading=YES; NSUInteger epoch=++_epoch;
    dispatch_async(_requests, ^{
        NSDictionary *reply=DHDeviceRequest(@"list_installed_apps", @{});
        NSDictionary *data=DHDeviceResponseData(reply);
        // Local status is an authenticated control-plane read, not a scan of App ports.
        NSDictionary *status=IDHSessionRequest(@{@"action":@"registrations"});
        dispatch_async(dispatch_get_main_queue(), ^{
            if(epoch!=self->_epoch)return;
            self->_loading=NO; [self.refreshControl endRefreshing];
            if (!DHManagerCatalogueIsValid(data) || ![status[@"ok"] boolValue] || ![status[@"agents"] isKindOfClass:NSDictionary.class]) {
                self->_error=DHDeviceResponseData(reply) ? @"设备状态读取失败；保留上次结果" : DHDeviceErrorText(reply);
                [self.tableView reloadData]; return;
            }
            BOOL changed=![self->_apps isEqual:data[@"apps"]] || ![self->_scope isEqual:[NSSet setWithArray:data[@"scope"]]] || ![self->_agents isEqual:status[@"agents"]] || self->_error || !self->_loaded;
            self->_apps=data[@"apps"]; self->_scope=[NSSet setWithArray:data[@"scope"]];
            self->_agents=status[@"agents"]; self->_error=nil; self->_loaded=YES;
            if(changed)[self rebuild];
        });
    });
}
- (void)rebuild {
    NSString *query=[_search.searchBar.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    NSMutableArray *rows=[NSMutableArray array];
    for(NSDictionary *app in _apps) {
        NSString *bundle=app[@"bundleId"];
        if([bundle isEqual:NSBundle.mainBundle.bundleIdentifier])continue;
        if([app[@"kind"] isEqual:@"system"] && ![_scope containsObject:bundle])continue;
        if(_filter.selectedSegmentIndex==1 && ![_scope containsObject:bundle])continue;
        if(query.length && ![app[@"name"] localizedCaseInsensitiveContainsString:query] && ![bundle localizedCaseInsensitiveContainsString:query])continue;
        [rows addObject:app];
    }
    _visible=rows; [self.tableView reloadData];
}
- (void)filterChanged { [self rebuild]; }
- (void)updateSearchResultsForSearchController:(__unused UISearchController *)controller { [self rebuild]; }
- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(__unused NSInteger)section { return MAX((NSUInteger)1,_visible.count); }
- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(__unused NSInteger)section { return _error; }
- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell=[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    cell.textLabel.font=[UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    cell.detailTextLabel.font=[UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
    cell.textLabel.adjustsFontForContentSizeCategory=YES; cell.detailTextLabel.adjustsFontForContentSizeCategory=YES;
    cell.detailTextLabel.numberOfLines=0;
    if(!_visible.count){cell.textLabel.text=_loaded?@"没有匹配的应用":(_error?@"设备服务不可用":@"正在读取应用…");cell.selectionStyle=UITableViewCellSelectionStyleNone;return cell;}
    NSDictionary *app=_visible[indexPath.row]; NSString *bundle=app[@"bundleId"];
    BOOL allowed=[_scope containsObject:bundle];
    cell.textLabel.text=app[@"name"];
    cell.detailTextLabel.text=[NSString stringWithFormat:@"%@\n%@", bundle,DHManagerRuntimeText(allowed,[app[@"running"] boolValue],_agents[bundle])];
    cell.imageView.image=DHAppListIcon(bundle,nil,app[@"name"]);
    UISwitch *toggle=[UISwitch new];toggle.on=allowed;toggle.enabled=_loaded&&!_error&&![_saving containsObject:bundle];
    toggle.accessibilityIdentifier=bundle;toggle.accessibilityLabel=[NSString stringWithFormat:@"%@的后续注入",app[@"name"]];
    [toggle addTarget:self action:@selector(toggleScope:) forControlEvents:UIControlEventValueChanged];cell.accessoryView=toggle;
    return cell;
}
- (void)toggleScope:(UISwitch *)sender {
    NSString *bundle=sender.accessibilityIdentifier;BOOL enabled=sender.on;
    if(!bundle.length||[_saving containsObject:bundle])return;
    [_saving addObject:bundle];++_epoch;_loading=NO;sender.enabled=NO;
    NSDictionary *arguments=@{@"add":enabled?@[bundle]:@[],@"remove":enabled?@[]:@[bundle]};
    dispatch_async(_requests, ^{
        NSDictionary *reply=DHDeviceRequest(@"set_injection_scope",arguments);NSDictionary *data=DHDeviceResponseData(reply);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self->_saving removeObject:bundle];
            if([data[@"scope"] isKindOfClass:NSArray.class])self->_scope=[NSSet setWithArray:data[@"scope"]];
            else {
                UIAlertController *alert=[UIAlertController alertControllerWithTitle:@"注入许可结果未确认" message:DHDeviceErrorText(reply) preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleCancel handler:nil]];
                [self presentViewController:alert animated:YES completion:nil];
            }
            [self rebuild];[self refresh];
        });
    });
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];if(!_visible.count)return;
    NSDictionary *app=_visible[indexPath.row];
    [self.navigationController pushViewController:[[DHAppStatusViewController alloc] initWithBundleId:app[@"bundleId"] name:app[@"name"]] animated:YES];
}
@end
