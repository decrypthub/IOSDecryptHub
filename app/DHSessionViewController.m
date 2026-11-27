// Per-App history; the internal controller name is not a session protocol.
#import "DHSessionViewController.h"
#import "DHAppHistoryModel.h"
#import "DHCaptureSettingsViewController.h"
#import "../src/session/idh_session_ipc.h"

static NSString *historyText(id value) { return [value isKindOfClass:NSString.class] ? value : @""; }
static NSString *categoryText(NSUInteger category) {
    NSArray *names = @[@"摘要", @"HMAC", @"对称加密", @"非对称加密", @"文件", @"系统", @"网络", @"Keychain", @"其他"];
    return category < names.count ? names[category] : @"其他";
}

@interface DHHistoryEventDetail : UIViewController
@property (nonatomic, copy) NSString *payload;
@end
@implementation DHHistoryEventDetail
- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"事件原始数据";
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    UITextView *text = [UITextView new];
    text.editable = NO; text.selectable = YES; text.text = self.payload;
    text.font = [UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
    text.adjustsFontForContentSizeCategory = YES;
    text.accessibilityLabel = @"事件原始 JSON";
    text.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:text];
    [NSLayoutConstraint activateConstraints:@[
        [text.leadingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.leadingAnchor constant:12],
        [text.trailingAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.trailingAnchor constant:-12],
        [text.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor],
        [text.bottomAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.bottomAnchor]]];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"复制"
        style:UIBarButtonItemStylePlain target:self action:@selector(copyPayload)];
}
- (void)copyPayload { UIPasteboard.generalPasteboard.string = self.payload; }
@end

@implementation DHSessionViewController {
    NSString *_bundleId;
    NSDictionary *_status;
    NSDictionary *_page;
    NSArray<NSDictionary *> *_events;
    NSArray<NSDictionary *> *_visibleEvents;
    BOOL _showToolProbes;
    NSUInteger _toolProbeCount;
    NSNumber *_before;
    NSMutableArray<NSNumber *> *_newerCursors;
    NSTimer *_timer;
    dispatch_queue_t _requests;
    BOOL _loading;
    BOOL _paused;
    NSString *_errorText;
    UIBarButtonItem *_newerButton;
    UIBarButtonItem *_latestButton;
    UIBarButtonItem *_olderButton;
    UIBarButtonItem *_pauseButton;
}

- (instancetype)initWithBundleId:(NSString *)bundleId name:(NSString *)name {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self) {
        _bundleId = [bundleId copy];
        self.title = name.length ? name : bundleId;
        _requests = dispatch_queue_create("com.iosdecrypthub.manager.app-history", DISPATCH_QUEUE_SERIAL);
        _events = @[];
        _visibleEvents = @[];
        _newerCursors = [NSMutableArray array];
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 68;
    _newerButton = [[UIBarButtonItem alloc] initWithTitle:@"较新" style:UIBarButtonItemStylePlain target:self action:@selector(newerPage)];
    _latestButton = [[UIBarButtonItem alloc] initWithTitle:@"最新" style:UIBarButtonItemStylePlain target:self action:@selector(latestPage)];
    _olderButton = [[UIBarButtonItem alloc] initWithTitle:@"更早" style:UIBarButtonItemStylePlain target:self action:@selector(olderPage)];
    _pauseButton = [[UIBarButtonItem alloc] initWithTitle:@"暂停刷新" style:UIBarButtonItemStylePlain target:self action:@selector(toggleRefresh)];
    self.navigationItem.rightBarButtonItem = _pauseButton;
    if (!self.historyOnly) {
        UIBarButtonItem *settings = [[UIBarButtonItem alloc] initWithImage:[UIImage systemImageNamed:@"slider.horizontal.3"]
            style:UIBarButtonItemStylePlain target:self action:@selector(openHookSettings)];
        settings.accessibilityLabel = @"Hook 设置";
        self.navigationItem.rightBarButtonItems = @[_pauseButton, settings];
    }
    self.toolbarItems = @[_newerButton,
        [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemFlexibleSpace target:nil action:nil], _latestButton,
        [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemFlexibleSpace target:nil action:nil], _olderButton];
    [self updateControls];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.navigationController setToolbarHidden:NO animated:animated];
    [self loadPageBefore:_before navigation:0];
    __weak typeof(self) weakSelf = self;
    _timer = [NSTimer scheduledTimerWithTimeInterval:1 repeats:YES block:^(__unused NSTimer *timer) {
        DHSessionViewController *strongSelf = weakSelf;
        if (strongSelf && !strongSelf->_paused && !strongSelf->_before)
            [strongSelf loadPageBefore:nil navigation:0];
    }];
}

- (void)viewWillDisappear:(BOOL)animated {
    [super viewWillDisappear:animated];
    [_timer invalidate]; _timer = nil;
    [self.navigationController setToolbarHidden:YES animated:animated];
}

- (void)loadPageBefore:(NSNumber *)cursor navigation:(NSInteger)navigation {
    if (_loading) return;
    _loading = YES;
    [self updateControls];
    NSString *bundle = _bundleId;
    NSDictionary *request = DHHistoryReadRequest(bundle, cursor);
    dispatch_async(_requests, ^{
        NSDictionary *status = IDHSessionRequest(@{@"action":@"status", @"bundleId":bundle});
        NSDictionary *page = IDHSessionRequest(request);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_loading = NO;
            BOOL redraw = NO;
            if (DHHistoryPageIsValid(page, bundle)) {
                NSDictionary *newStatus = [status[@"ok"] boolValue] ? status : nil;
                redraw = ![self->_page isEqual:page] ||
                    (self->_status != newStatus && ![self->_status isEqual:newStatus]) ||
                    self->_errorText.length > 0 || navigation != 0;
                // Commit page/cursor together only after successful readback.
                // A failed older/newer request keeps the visible page intact.
                if (navigation == 1) [self->_newerCursors addObject:self->_before ?: @0];
                else if (navigation == -1 && self->_newerCursors.count) [self->_newerCursors removeLastObject];
                else if (navigation == -2) { [self->_newerCursors removeAllObjects]; self->_paused = NO; }
                self->_before = cursor;
                self->_page = page;
                self->_events = [[page[@"events"] reverseObjectEnumerator] allObjects];
                [self rebuildVisibleEvents];
                self->_status = newStatus;
                self->_errorText = nil;
            } else {
                redraw = !self->_errorText.length;
                self->_errorText = @"读取失败，保留上次记录。请检查设备服务后重试。";
            }
            [self updateControls];
            if (redraw) [self.tableView reloadData];
        });
    });
}

- (void)rebuildVisibleEvents {
    NSMutableArray *visible = [NSMutableArray array];
    _toolProbeCount = 0;
    for (NSDictionary *event in _events) {
        BOOL probe = DHHistoryIsToolProbe(event);
        if (probe) _toolProbeCount++;
        if (!probe || _showToolProbes) [visible addObject:event];
    }
    _visibleEvents = visible;
}

- (void)openHookSettings {
    if (self.historyOnly) return;
    [self.navigationController pushViewController:[[DHCaptureSettingsViewController alloc]
        initWithBundleId:_bundleId name:self.title] animated:YES];
}

- (void)updateControls {
    _newerButton.enabled = !_loading && _newerCursors.count > 0;
    _latestButton.enabled = !_loading;
    _olderButton.enabled = !_loading && DHHistoryOlderCursor(_page) != nil;
    // Stable control identity: polling must not replace a button mid-touch.
    NSString *title = _paused ? @"继续刷新" : @"暂停刷新";
    if (![_pauseButton.title isEqual:title]) _pauseButton.title = title;
}
- (void)toggleRefresh {
    _paused = !_paused;
    [self updateControls];
    [self.tableView reloadData];
    if (!_paused && !_before) [self loadPageBefore:nil navigation:0];
}
- (void)scrollViewWillBeginDragging:(__unused UIScrollView *)scrollView {
    // Reading must not jump as the latest fixed-size window moves.
    _paused = YES; [self updateControls];
}
- (void)olderPage {
    NSNumber *cursor = DHHistoryOlderCursor(_page);
    if (!_loading && cursor) [self loadPageBefore:cursor navigation:1];
}
- (void)newerPage {
    if (_loading || !_newerCursors.count) return;
    NSNumber *cursor = _newerCursors.lastObject;
    [self loadPageBefore:cursor.unsignedLongLongValue ? cursor : nil navigation:-1];
}
- (void)latestPage { if (!_loading) [self loadPageBefore:nil navigation:-2]; }

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView { return 2; }
- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    return section == 0 ? (_toolProbeCount ? 3 : 2) : _visibleEvents.count;
}
- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section {
    return section == 0 ? @"应用状态" : @"已保存记录";
}
- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section != 1) return nil;
    if (_errorText.length) return _page ? [NSString stringWithFormat:@"%@ · %@", DHHistoryPagePosition(_page, _newerCursors.count + 1), _errorText] : _errorText;
    if (!_page) return @"正在读取记录…";
    if (!_events.count) return @"暂无已保存记录。";
    if (!_visibleEvents.count && _toolProbeCount) return [NSString stringWithFormat:@"%@ · 本页工具相关探测已折叠，可在上方展开；记录未删除。", DHHistoryPagePosition(_page, _newerCursors.count + 1)];
    NSString *mode = _before ? @"历史页" : (_paused ? @"刷新已暂停" : @"实时刷新");
    return [NSString stringWithFormat:@"%@ · 共 %@ 条 · 当前 %lu 条 · %@。暂停刷新仅影响此页，不停止采集。",
        DHHistoryPagePosition(_page, _newerCursors.count + 1), _page[@"summary"][@"count"], (unsigned long)_events.count, mode];
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    cell.textLabel.numberOfLines = 0; cell.detailTextLabel.numberOfLines = 0;
    cell.textLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    cell.detailTextLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
    cell.textLabel.adjustsFontForContentSizeCategory = YES;
    cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
    cell.selectionStyle = UITableViewCellSelectionStyleNone;
    if (indexPath.section == 0) {
        if (indexPath.row == 0) {
            cell.textLabel.text = @"采集状态";
            NSDictionary *agent = [_status[@"agent"] isKindOfClass:NSDictionary.class] ? _status[@"agent"] : nil;
            if (_errorText.length) cell.detailTextLabel.text = @"连接未确认；保留上次记录";
            else if (agent) cell.detailTextLabel.text = [NSString stringWithFormat:@"Agent 已响应 · PID %@ · %@",agent[@"pid"],agent[@"agentBuild"]];
            else cell.detailTextLabel.text = @"当前无在线 Agent，已存记录仍可查看";
        } else if (indexPath.row == 1) {
            cell.textLabel.text = _bundleId;
            cell.detailTextLabel.text = _page ? [NSString stringWithFormat:@"%@ 条已保存记录 · %@",_page[@"summary"][@"count"],DHHistoryPagePosition(_page, _newerCursors.count + 1)] : @"正在读取…";
        } else {
            cell.textLabel.text = [NSString stringWithFormat:@"工具相关探测 · %lu 条",(unsigned long)_toolProbeCount];
            cell.detailTextLabel.text = _showToolProbes ? @"已展开，点按收起。按地址/路径归类，不认定来源。" : @"已折叠，点按展开。仅改变显示，不删除原始记录。";
            cell.selectionStyle = UITableViewCellSelectionStyleDefault;
        }
    } else {
        NSDictionary *event = _visibleEvents[indexPath.row];
        NSString *algorithm = historyText(event[@"algorithm"]);
        cell.textLabel.text = [NSString stringWithFormat:@"#%@ · %@", event[@"seq"], algorithm.length ? algorithm : categoryText([event[@"category"] unsignedIntegerValue])];
        NSString *operation = historyText(event[@"operation"]);
        NSString *preview = historyText(event[@"preview"]);
        if (!preview.length) preview = historyText(event[@"detail"]);
        if (preview.length > 180) preview = [[preview substringToIndex:180] stringByAppendingString:@"…"];
        cell.detailTextLabel.text = [NSString stringWithFormat:@"%@%@%@",operation,operation.length && preview.length ? @"\n" : @"",preview];
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (indexPath.section == 0 && indexPath.row == 2 && _toolProbeCount) {
        _showToolProbes = !_showToolProbes; [self rebuildVisibleEvents]; [self.tableView reloadData]; return;
    }
    if (indexPath.section != 1 || indexPath.row >= _visibleEvents.count) return;
    NSData *raw = [NSJSONSerialization dataWithJSONObject:_visibleEvents[indexPath.row]
        options:NSJSONWritingPrettyPrinted | NSJSONWritingSortedKeys error:NULL];
    if (!raw) return;
    DHHistoryEventDetail *detail = [DHHistoryEventDetail new];
    detail.payload = [[NSString alloc] initWithData:raw encoding:NSUTF8StringEncoding];
    [self.navigationController pushViewController:detail animated:YES];
}
@end
