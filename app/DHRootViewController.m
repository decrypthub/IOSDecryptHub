// Manager is a local device client, not an analysis workbench.
#import "DHRootViewController.h"
#import "DHAppStatusViewController.h"
#import "DHDeviceClient.h"
#import "DHManagerState.h"
#import "../src/session/idh_session_ipc.h"
#import "DHSettingsViewController.h"
#import "DHConfigStore.h"
#import "dh_shared.h"
#import "DHAppEnumerator.h"
#import <math.h>

// Keep the same selection in both placements; the navigation bar cannot grow with accessibility text.
@interface DHManagerAppFilterControl : UIControl
@property(nonatomic) NSInteger selectedSegmentIndex;
- (void)updateForTraitCollection:(UITraitCollection *)traits;
@end
@implementation DHManagerAppFilterControl {
    NSArray<UIButton *> *_buttons;
    UIStackView *_stack;
}
- (instancetype)initWithFrame:(CGRect)frame {
    if ((self=[super initWithFrame:frame])) {
        NSMutableArray *buttons=[NSMutableArray array];
        for (NSString *title in @[@"全部",@"已启用"]) {
            UIButton *button=[UIButton buttonWithType:UIButtonTypeSystem];
            button.tag=buttons.count; [button setTitle:title forState:UIControlStateNormal];
            button.accessibilityIdentifier=button.tag==0?@"manager.app-filter.all":@"manager.app-filter.enabled";
            button.titleLabel.numberOfLines=0; button.titleLabel.textAlignment=NSTextAlignmentCenter;
            button.titleLabel.adjustsFontForContentSizeCategory=YES;
            button.tintColor=UIColor.labelColor; button.layer.cornerRadius=7;
            [button.heightAnchor constraintGreaterThanOrEqualToConstant:44].active=YES;
            [button.widthAnchor constraintGreaterThanOrEqualToConstant:44].active=YES;
            [button addTarget:self action:@selector(selectFilter:) forControlEvents:UIControlEventTouchUpInside];
            [buttons addObject:button];
        }
        _buttons=buttons; _stack=[[UIStackView alloc] initWithArrangedSubviews:_buttons];
        _stack.spacing=4; _stack.alignment=UIStackViewAlignmentFill;
        _stack.translatesAutoresizingMaskIntoConstraints=NO; [self addSubview:_stack];
        [NSLayoutConstraint activateConstraints:@[[_stack.topAnchor constraintEqualToAnchor:self.topAnchor],[_stack.bottomAnchor constraintEqualToAnchor:self.bottomAnchor],[_stack.leadingAnchor constraintEqualToAnchor:self.leadingAnchor],[_stack.trailingAnchor constraintEqualToAnchor:self.trailingAnchor]]];
        self.backgroundColor=UIColor.tertiarySystemFillColor; self.layer.cornerRadius=8;
        [self updateForTraitCollection:self.traitCollection]; self.selectedSegmentIndex=0;
    }
    return self;
}
- (void)updateForTraitCollection:(UITraitCollection *)traits {
    UILayoutConstraintAxis axis=UIContentSizeCategoryIsAccessibilityCategory(traits.preferredContentSizeCategory)?UILayoutConstraintAxisVertical:UILayoutConstraintAxisHorizontal;
    UIFont *font=[UIFont preferredFontForTextStyle:UIFontTextStyleSubheadline compatibleWithTraitCollection:traits];
    if (_stack.axis==axis && [_buttons.firstObject.titleLabel.font isEqual:font]) return;
    _stack.axis=axis;
    for (UIButton *button in _buttons) button.titleLabel.font=font;
    [self invalidateIntrinsicContentSize];
}
- (void)setSelectedSegmentIndex:(NSInteger)index {
    if (index<0 || index>=(NSInteger)_buttons.count) return;
    _selectedSegmentIndex=index;
    for (UIButton *button in _buttons) {
        button.selected=button.tag==index;
        button.backgroundColor=button.selected?UIColor.secondarySystemGroupedBackgroundColor:UIColor.clearColor;
        button.accessibilityTraits=UIAccessibilityTraitButton|(button.selected?UIAccessibilityTraitSelected:0);
    }
}
- (void)selectFilter:(UIButton *)sender {
    if (self.selectedSegmentIndex==sender.tag) return;
    self.selectedSegmentIndex=sender.tag; [self sendActionsForControlEvents:UIControlEventValueChanged];
}
- (CGSize)sizeThatFits:(CGSize)size {
    CGFloat width=0,height=0;
    for (UIButton *button in _buttons) {
        CGSize title=[button.titleLabel sizeThatFits:CGSizeMake(MAX(1,size.width-24),CGFLOAT_MAX)];
        CGFloat buttonWidth=MAX(44,ceil(title.width)+24),buttonHeight=MAX(44,ceil(title.height)+16);
        if (_stack.axis==UILayoutConstraintAxisVertical) { width=MAX(width,buttonWidth); height+=buttonHeight; }
        else { width+=buttonWidth; height=MAX(height,buttonHeight); }
    }
    if (_stack.axis==UILayoutConstraintAxisVertical) height+=_stack.spacing;
    else width+=_stack.spacing;
    return CGSizeMake(width,height);
}
- (CGSize)intrinsicContentSize { return [self sizeThatFits:CGSizeMake(CGFLOAT_MAX,CGFLOAT_MAX)]; }
@end

@interface DHRootViewController () <UISearchResultsUpdating>
- (void)refreshUpdateBadge;
@end
static void dh_root_updater_state_changed(__unused CFNotificationCenterRef center,
    __unused void *observer, __unused CFStringRef name,
    __unused const void *object, __unused CFDictionaryRef info) {
    DHRootViewController *vc=(__bridge DHRootViewController *)observer;
    dispatch_async(dispatch_get_main_queue(), ^{ [vc refreshUpdateBadge]; });
}
@implementation DHRootViewController {
    NSArray<NSDictionary *> *_apps;
    NSArray<NSDictionary *> *_visible;
    NSSet<NSString *> *_scope;
    NSDictionary *_agents;
    UISearchController *_search;
    DHManagerAppFilterControl *_filter;
    UIView *_filterHeader;
    UIView *_settingsBadge;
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
    _filter=[DHManagerAppFilterControl new];
    _filterHeader=[UIView new];
    _filter.selectedSegmentIndex=0;
    [_filter addTarget:self action:@selector(filterChanged) forControlEvents:UIControlEventValueChanged];
    [self updateFilterLayout];
    UIButton *settingsBtn=[UIButton buttonWithType:UIButtonTypeSystem];
    [settingsBtn setImage:[UIImage systemImageNamed:@"gearshape"] forState:UIControlStateNormal];
    settingsBtn.frame=CGRectMake(0, 0, 34, 34);
    settingsBtn.accessibilityLabel=@"设置";
    [settingsBtn addTarget:self action:@selector(openSettings) forControlEvents:UIControlEventTouchUpInside];
    _settingsBadge=[[UIView alloc] initWithFrame:CGRectMake(23, 5, 8, 8)];
    _settingsBadge.backgroundColor=UIColor.systemRedColor;
    _settingsBadge.layer.cornerRadius=4;
    _settingsBadge.userInteractionEnabled=NO;
    _settingsBadge.hidden=YES;
    [settingsBtn addSubview:_settingsBadge];
    self.navigationItem.rightBarButtonItem=[[UIBarButtonItem alloc] initWithCustomView:settingsBtn];
    CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(),
        (__bridge const void *)self, dh_root_updater_state_changed,
        (__bridge CFStringRef)DH_NOTIFY_STATE, NULL,
        CFNotificationSuspensionBehaviorDeliverImmediately);
    [self refreshUpdateBadge];
    _search=[[UISearchController alloc] initWithSearchResultsController:nil];
    _search.searchResultsUpdater=self; _search.obscuresBackgroundDuringPresentation=NO;
    _search.searchBar.placeholder=@"搜索应用名称或 Bundle ID";
    self.navigationItem.searchController=_search; self.navigationItem.hidesSearchBarWhenScrolling=NO;
    self.definesPresentationContext=YES;
    self.refreshControl=[UIRefreshControl new];
    [self.refreshControl addTarget:self action:@selector(refresh) forControlEvents:UIControlEventValueChanged];
}
- (void)updateFilterLayout {
    [_filter updateForTraitCollection:self.traitCollection];
    if (UIContentSizeCategoryIsAccessibilityCategory(self.traitCollection.preferredContentSizeCategory)) {
        self.navigationItem.titleView=nil;
        if (_filter.superview!=_filterHeader) [_filterHeader addSubview:_filter];
        CGFloat width=CGRectGetWidth(self.tableView.bounds);
        CGSize size=[_filter sizeThatFits:CGSizeMake(MAX(44,width-32),CGFLOAT_MAX)];
        _filter.frame=CGRectMake(16,8,MAX(44,width-32),size.height);
        CGRect frame=CGRectMake(0,0,width,size.height+16);
        if (self.tableView.tableHeaderView!=_filterHeader || !CGRectEqualToRect(_filterHeader.frame,frame)) {
            _filterHeader.frame=frame; self.tableView.tableHeaderView=_filterHeader;
        }
    } else {
        if (self.tableView.tableHeaderView==_filterHeader) self.tableView.tableHeaderView=nil;
        if (self.navigationItem.titleView!=_filter) {
            [_filter removeFromSuperview]; self.navigationItem.titleView=_filter;
        }
        [_filter sizeToFit];
    }
}
- (void)viewDidLayoutSubviews { [super viewDidLayoutSubviews]; [self updateFilterLayout]; }
- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if (![previousTraitCollection.preferredContentSizeCategory isEqualToString:self.traitCollection.preferredContentSizeCategory]) [self updateFilterLayout];
}
- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated]; [self refreshUpdateBadge]; [self refresh];
    __weak typeof(self) weakSelf=self;
    _timer=[NSTimer scheduledTimerWithTimeInterval:4 repeats:YES block:^(__unused NSTimer *t){[weakSelf refresh];}];
}
- (void)dealloc {
    CFNotificationCenterRemoveObserver(CFNotificationCenterGetDarwinNotifyCenter(),
        (__bridge const void *)self, (__bridge CFStringRef)DH_NOTIFY_STATE, NULL);
}
- (void)refreshUpdateBadge {
    NSString *pending=DHPendingUpdateVersion();
    BOOL hasUpdate=pending.length>0;
    _settingsBadge.hidden=!hasUpdate;
    self.navigationItem.rightBarButtonItem.customView.accessibilityLabel=hasUpdate
        ? [NSString stringWithFormat:@"设置（发现新版本 %@）", pending]
        : @"设置";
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
