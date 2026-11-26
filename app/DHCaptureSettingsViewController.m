#import "DHCaptureSettingsViewController.h"
#import "../src/session/idh_session_ipc.h"

static NSDictionary *policyCopy(NSDictionary *policy) {
    if (![policy isKindOfClass:NSDictionary.class]) return nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:policy options:0 error:nil];
    return data ? [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:nil] : nil;
}

static NSString *captureStatus(NSDictionary *snapshot) {
    NSString *status = snapshot[@"status"];
    return @{@"applied":@"已保存，在线进程已应用", @"pending":@"已保存，等待进程确认",
        @"offline":@"应用不在线；保存后将在下次连接时应用", @"observed":@"已读取进程配置，尚未设为统一策略",
        @"inconsistent":@"多个进程配置不同，请确认统一策略", @"unsupported_agent":@"当前 Agent 不支持细分配置，请更新完整安装包"}[status] ?: @"尚未取得配置状态";
}

@implementation DHCaptureSettingsViewController {
    NSString *_bundleId;
    NSDictionary *_snapshot;
    NSMutableDictionary *_draft;
    NSMutableSet<NSString *> *_expanded;
    NSString *_error;
    dispatch_queue_t _requests;
    NSTimer *_timer;
    NSUInteger _generation;
    BOOL _loading;
    BOOL _working;
}

- (instancetype)initWithBundleId:(NSString *)bundleId name:(NSString *)name {
    self = [super initWithStyle:UITableViewStyleInsetGrouped];
    if (self) {
        _bundleId = [bundleId copy];
        self.title = name.length ? [name stringByAppendingString:@" 设置"] : @"App 设置";
        _expanded = [NSMutableSet new];
        _requests = dispatch_queue_create("com.iosdecrypthub.manager.capture", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 54;
    self.navigationItem.hidesBackButton = YES;
    self.navigationItem.leftBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"返回" style:UIBarButtonItemStylePlain target:self action:@selector(goBack)];
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"保存" style:UIBarButtonItemStyleDone target:self action:@selector(save)];
    self.refreshControl = [UIRefreshControl new];
    [self.refreshControl addTarget:self action:@selector(refresh) forControlEvents:UIControlEventValueChanged];
    [self updateSave];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refresh];
    __weak typeof(self) weakSelf = self;
    _timer = [NSTimer scheduledTimerWithTimeInterval:2 repeats:YES block:^(__unused NSTimer *timer) { [weakSelf refresh]; }];
}

- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated];
    [_timer invalidate]; _timer = nil;
}

- (BOOL)dirty { return _draft && ![_draft isEqual:_snapshot[@"policy"]]; }
- (void)updateSave { self.navigationItem.rightBarButtonItem.enabled = [self dirty] && !_working; }

- (void)refresh {
    if (_loading || _working) { [self.refreshControl endRefreshing]; return; }
    _loading = YES;
    NSUInteger generation = _generation;
    dispatch_async(_requests, ^{
        NSDictionary *reply = IDHSessionRequest(@{@"action":@"capture_settings_get", @"bundleId":self->_bundleId});
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_loading = NO; [self.refreshControl endRefreshing];
            if (generation != self->_generation) return;
            if (![reply[@"ok"] boolValue]) {
                self->_error = reply[@"error"] ?: @"设备服务不可达，请重试";
            } else {
                self->_error = nil;
                // Polling must not replace either a draft or its conflict-detection baseline.
                if (![self dirty]) {
                    self->_snapshot = reply;
                    self->_draft = (NSMutableDictionary *)policyCopy(reply[@"policy"]);
                } else {
                    NSMutableDictionary *state = [self->_snapshot mutableCopy];
                    state[@"status"] = reply[@"status"];
                    state[@"processes"] = reply[@"processes"];
                    self->_snapshot = state;
                }
            }
            [self updateSave]; [self.tableView reloadData];
        });
    });
}

- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView {
    return 1 + (NSInteger)[_snapshot[@"catalogue"] count];
}
- (NSDictionary *)groupAt:(NSInteger)section { return _snapshot[@"catalogue"][section - 1]; }
- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == 0) return 1;
    NSDictionary *group = [self groupAt:section];
    return 1 + ([_expanded containsObject:group[@"id"]] ? (NSInteger)[group[@"leaves"] count] : 0);
}
- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 0) return _error ?: ([self dirty] ? @"有未保存更改；不会因刷新或返回自动应用。" : captureStatus(_snapshot));
    return nil;
}

- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    UITableViewCell *cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    cell.textLabel.numberOfLines = 0; cell.detailTextLabel.numberOfLines = 0;
    cell.textLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    cell.detailTextLabel.font = [UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
    cell.textLabel.adjustsFontForContentSizeCategory = YES;
    cell.detailTextLabel.adjustsFontForContentSizeCategory = YES;
    if (indexPath.section == 0) {
        cell.textLabel.text = @"Hook 采集";
        cell.detailTextLabel.text = _bundleId;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        return cell;
    }
    NSDictionary *group = [self groupAt:indexPath.section];
    BOOL leaf = indexPath.row > 0;
    NSDictionary *item = leaf ? group[@"leaves"][indexPath.row - 1] : group;
    NSString *map = leaf ? @"digests" : @"groups";
    UISwitch *toggle = [UISwitch new];
    toggle.on = [_draft[map][item[@"id"]] boolValue];
    toggle.enabled = _draft && !_working && (!leaf || [_draft[@"groups"][group[@"id"]] boolValue]);
    toggle.tag = indexPath.section * 1000 + indexPath.row;
    toggle.accessibilityLabel = [item[@"title"] stringByAppendingString:@" 采集开关"];
    [toggle addTarget:self action:@selector(toggle:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = toggle;
    cell.indentationLevel = leaf ? 1 : 0;
    cell.textLabel.text = item[@"title"];
    cell.detailTextLabel.text = !leaf && [group[@"leaves"] count] ?
        ([_expanded containsObject:group[@"id"]] ? @"轻点收起细分项" : @"轻点展开细分项") :
        [NSString stringWithFormat:@"%lu 个绑定方法 · 轻点查看", (unsigned long)[item[@"methods"] count]];
    if (leaf && ![_draft[@"groups"][group[@"id"]] boolValue]) cell.detailTextLabel.text = @"本组已关闭，子项选择仍保留 · 轻点查看方法";
    return cell;
}

- (void)toggle:(UISwitch *)toggle {
    NSInteger section = toggle.tag / 1000, row = toggle.tag % 1000;
    NSDictionary *group = [self groupAt:section];
    NSDictionary *item = row ? group[@"leaves"][row - 1] : group;
    _draft[row ? @"digests" : @"groups"][item[@"id"]] = @(toggle.on);
    [self updateSave]; [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:section] withRowAnimation:UITableViewRowAnimationNone];
    [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:0] withRowAnimation:UITableViewRowAnimationNone];
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (!indexPath.section) return;
    NSDictionary *group = [self groupAt:indexPath.section];
    if (!indexPath.row && [group[@"leaves"] count]) {
        if ([_expanded containsObject:group[@"id"]]) [_expanded removeObject:group[@"id"]]; else [_expanded addObject:group[@"id"]];
        [tableView reloadSections:[NSIndexSet indexSetWithIndex:indexPath.section] withRowAnimation:UITableViewRowAnimationAutomatic]; return;
    }
    NSDictionary *item = indexPath.row ? group[@"leaves"][indexPath.row - 1] : group;
    UIViewController *detail = [UIViewController new]; detail.title = item[@"title"];
    UITextView *text = [UITextView new]; text.editable = NO;
    text.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody]; text.adjustsFontForContentSizeCategory = YES;
    NSMutableString *body = [NSMutableString stringWithString:@"源码声明的绑定方法（不等同于已命中或已卸载）\n\n"];
    for (NSString *method in item[@"methods"]) [body appendFormat:@"%@\n", method];
    for (NSDictionary *process in _snapshot[@"processes"]) {
        [body appendFormat:@"\n进程 %@ · %@\n", process[@"pid"], [process[@"applied"] boolValue] ? @"配置已应用" : @"配置尚未确认"];
        for (NSString *method in item[@"methods"]) {
            NSNumber *ready = process[@"bindings"][method];
            if (ready) [body appendFormat:@"%@: %@\n", method, ready.boolValue ? @"原函数已就绪" : @"原函数未确认"];
        }
    }
    text.text = body; text.backgroundColor = UIColor.systemBackgroundColor;
    detail.view = text; [self.navigationController pushViewController:detail animated:YES];
}

- (void)save {
    if (![self dirty] || _working) return;
    _working = YES; _generation++; [self updateSave]; [self.tableView reloadData];
    NSDictionary *policy = policyCopy(_draft), *base = policyCopy(_snapshot[@"policy"]);
    NSDictionary *request = @{@"action":@"capture_settings_set", @"bundleId":_bundleId,
        @"settings":@{@"revision":_snapshot[@"revision"] ?: @"0", @"policy":policy}};
    dispatch_async(_requests, ^{
        NSDictionary *reply = IDHSessionRequest(request);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_working = NO;
            if ([reply[@"ok"] boolValue]) {
                self->_snapshot = reply; self->_draft = (NSMutableDictionary *)policyCopy(reply[@"policy"]); self->_error = nil;
            } else if ([reply[@"error"] isEqual:@"revision_conflict"]) {
                [self showConflict:reply base:base draft:policy];
            } else self->_error = [NSString stringWithFormat:@"保存失败：%@。草稿已保留。", reply[@"error"] ?: @"设备服务不可达"];
            [self updateSave]; [self.tableView reloadData];
        });
    });
}

- (void)showConflict:(NSDictionary *)latest base:(NSDictionary *)base draft:(NSDictionary *)draft {
    _error = @"配置已被其它客户端修改，草稿未覆盖。";
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"配置冲突" message:@"可读取最新配置，或仅合并你改动的项目后检查并重新保存。" preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"保留草稿" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"读取最新" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        self->_snapshot = latest; self->_draft = (NSMutableDictionary *)policyCopy(latest[@"policy"]); self->_error = nil;
        [self updateSave]; [self.tableView reloadData];
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"合并我的更改" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        NSMutableDictionary *merged = (NSMutableDictionary *)policyCopy(latest[@"policy"]);
        if (!merged) return;
        for (NSString *map in @[@"groups", @"digests"]) for (NSString *key in draft[map])
            if (![base[map][key] isEqual:draft[map][key]]) merged[map][key] = draft[map][key];
        self->_snapshot = latest; self->_draft = merged; self->_error = @"已合并，检查后请重新保存。";
        [self updateSave]; [self.tableView reloadData];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)goBack {
    if (_working) return;
    if (![self dirty]) { [self.navigationController popViewControllerAnimated:YES]; return; }
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"有未保存更改" message:@"返回会放弃当前草稿，设备配置不会改变。" preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"继续编辑" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"放弃并返回" style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action) { [self.navigationController popViewControllerAnimated:YES]; }]];
    [self presentViewController:alert animated:YES completion:nil];
}
@end
