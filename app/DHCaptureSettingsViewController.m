#import "DHCaptureSettingsViewController.h"
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import "../src/session/idh_session_ipc.h"
#import "../src/core/dh_app_settings_schema.h"

static NSDictionary *policyCopy(NSDictionary *policy) {
    if (![policy isKindOfClass:NSDictionary.class]) return nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:policy options:0 error:nil];
    return data ? [NSJSONSerialization JSONObjectWithData:data options:NSJSONReadingMutableContainers error:nil] : nil;
}

static NSString *captureStatus(NSDictionary *snapshot) {
    NSString *status = snapshot[@"status"];
    return @{@"applied":@"已保存，在线进程已应用", @"pending":@"已保存，等待进程确认",
        @"offline":@"应用不在线；保存后将在下次连接时应用"}[status] ?: @"尚未取得配置状态";
}

@interface DHSettingFieldsController : UITableViewController
@property(nonatomic,strong) NSMutableDictionary *record;
@property(nonatomic,strong) NSArray<NSDictionary *> *fields;
@property(nonatomic,copy) BOOL (^updateField)(NSString *,id);
@end
@implementation DHSettingFieldsController
- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(__unused NSInteger)section {return self.fields.count;}
- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)path {
    NSDictionary *field=self.fields[path.row];id value=self.record[field[@"key"]];
    UITableViewCell *cell=[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    cell.textLabel.text=field[@"title"];cell.textLabel.numberOfLines=0;cell.detailTextLabel.numberOfLines=0;
    cell.textLabel.font=[UIFont preferredFontForTextStyle:UIFontTextStyleBody];
    if ([field[@"type"] isEqual:@"bool"]) {
        UISwitch *toggle=[UISwitch new];toggle.on=[value boolValue];toggle.tag=path.row;toggle.accessibilityLabel=field[@"title"];
        [toggle addTarget:self action:@selector(toggle:) forControlEvents:UIControlEventValueChanged];cell.accessoryView=toggle;
    } else {cell.accessoryType=UITableViewCellAccessoryDisclosureIndicator;cell.detailTextLabel.text=[value isKindOfClass:NSArray.class]?[NSString stringWithFormat:@"%lu 条规则 · 轻点编辑",(unsigned long)[value count]]:[value description];}
    return cell;
}
- (void)toggle:(UISwitch *)toggle {NSDictionary *f=self.fields[toggle.tag];if (!self.updateField(f[@"key"],@(toggle.on))) toggle.on=!toggle.on;}
- (void)tableView:(__unused UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)path {
    [tableView deselectRowAtIndexPath:path animated:YES];NSDictionary *f=self.fields[path.row];if ([f[@"type"] isEqual:@"bool"]) return;
    id value=self.record[f[@"key"]];BOOL list=[f[@"type"] isEqual:@"list"];
    UIViewController *editor=[UIViewController new];editor.title=f[@"title"];
    UITextView *text=[UITextView new];text.font=[UIFont preferredFontForTextStyle:UIFontTextStyleBody];text.adjustsFontForContentSizeCategory=YES;
    text.backgroundColor=UIColor.systemBackgroundColor;text.text=list?[value componentsJoinedByString:@"\n"]:[value description];
    text.autocorrectionType=UITextAutocorrectionTypeNo;text.autocapitalizationType=UITextAutocapitalizationTypeNone;
    if ([f[@"type"] isEqual:@"number"]) text.keyboardType=UIKeyboardTypeNumberPad;
    editor.view=text;
    __weak typeof(self) weakSelf=self;
    editor.navigationItem.rightBarButtonItem=[[UIBarButtonItem alloc] initWithTitle:@"应用到草稿" style:UIBarButtonItemStyleDone target:nil action:nil];
    editor.navigationItem.rightBarButtonItem.primaryAction=[UIAction actionWithTitle:@"应用到草稿" image:nil identifier:nil handler:^(__unused UIAction *action) {
        id next=text.text ?: @"";
        if (list) {NSMutableArray *lines=[NSMutableArray new];for(NSString *line in [text.text componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]) if(line.length)[lines addObject:line];next=lines;}
        if ([f[@"type"] isEqual:@"number"]) {NSScanner *scanner=[NSScanner scannerWithString:text.text];long long n=0;if(![scanner scanLongLong:&n] || !scanner.isAtEnd || n<0) next=NSNull.null;else next=@(n);}
        if (!weakSelf.updateField(f[@"key"],next)) {
            UIAlertController *alert=[UIAlertController alertControllerWithTitle:@"内容不符合要求" message:@"请检查字段格式、重复或超长规则，以及配置总大小。IDFV/IDFA须为UUID或留空。" preferredStyle:UIAlertControllerStyleAlert];
            [alert addAction:[UIAlertAction actionWithTitle:@"继续编辑" style:UIAlertActionStyleCancel handler:nil]];[editor presentViewController:alert animated:YES completion:nil];return;
        }
        [weakSelf.tableView reloadData];[weakSelf.navigationController popViewControllerAnimated:YES];
    }];
    [self.navigationController pushViewController:editor animated:YES];
}
@end

@interface DHImportSectionsController : UITableViewController
@property(nonatomic,strong) NSMutableSet *selected;
@property(nonatomic,copy) void (^applySections)(NSArray *);
@property(nonatomic,copy) NSString *(^previewSections)(NSArray *);
@end
@implementation DHImportSectionsController
- (void)viewDidLoad {
    [super viewDidLoad];self.title=@"选择导入板块";self.selected=[NSMutableSet setWithArray:DHAppSettingsSections()];
    __weak typeof(self) weakSelf=self;
    self.navigationItem.rightBarButtonItem=[[UIBarButtonItem alloc] initWithTitle:@"载入草稿" style:UIBarButtonItemStyleDone target:nil action:nil];
    self.navigationItem.rightBarButtonItem.primaryAction=[UIAction actionWithTitle:@"载入草稿" image:nil identifier:nil handler:^(__unused UIAction *action){
        typeof(self) strongSelf=weakSelf;if(!strongSelf || !strongSelf.selected.count)return;
        NSArray *sections=[strongSelf.selected.allObjects sortedArrayUsingSelector:@selector(compare:)];
        NSString *message=strongSelf.previewSections?strongSelf.previewSections(sections):@"仅替换所选板块的本地草稿，不保存到设备。";
        UIAlertController *alert=[UIAlertController alertControllerWithTitle:@"检查导入覆盖范围" message:message preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"取消，保留草稿" style:UIAlertActionStyleCancel handler:nil]];
        [alert addAction:[UIAlertAction actionWithTitle:@"确认载入草稿" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *item){strongSelf.applySections(sections);[strongSelf.navigationController popViewControllerAnimated:YES];}]];
        [strongSelf presentViewController:alert animated:YES completion:nil];
    }];
}
- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(__unused NSInteger)section {
    return self.previewSections?self.previewSections(self.selected.allObjects):@"只载入草稿；检查后明确保存才会应用。";
}
- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(__unused NSInteger)section {return 4;}
- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)path {UITableViewCell *cell=[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault reuseIdentifier:nil];cell.textLabel.text=@[@"Hook采集",@"噪声规则",@"伪装与绕过",@"日志保留"][path.row];cell.accessoryType=[self.selected containsObject:DHAppSettingsSections()[path.row]]?UITableViewCellAccessoryCheckmark:UITableViewCellAccessoryNone;return cell;}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)path {[tableView deselectRowAtIndexPath:path animated:YES];NSString *key=DHAppSettingsSections()[path.row];if([self.selected containsObject:key])[self.selected removeObject:key];else[self.selected addObject:key];self.navigationItem.rightBarButtonItem.enabled=self.selected.count>0;[tableView reloadData];}
@end

static NSMutableDictionary *mergeSettings(NSDictionary *base, NSDictionary *draft, NSDictionary *current) {
    NSMutableDictionary *result=(NSMutableDictionary *)policyCopy(current);
    for (NSString *key in draft) {
        id before=base[key],after=draft[key];if ([before isEqual:after]) continue;
        if ([before isKindOfClass:NSDictionary.class] && [after isKindOfClass:NSDictionary.class] && [result[key] isKindOfClass:NSDictionary.class]) result[key]=mergeSettings(before,after,result[key]);
        else result[key]=after;
    } return result;
}
@interface DHCaptureSettingsViewController () <UIDocumentPickerDelegate>
@end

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
    NSURL *_pendingExportURL;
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

- (BOOL)dirty { return _draft && ![_draft isEqual:_snapshot[@"settings"]]; }
- (void)updateSave { self.navigationItem.rightBarButtonItem.enabled = [self dirty] && !_working; }

- (void)refresh {
    if (_loading || _working) { [self.refreshControl endRefreshing]; return; }
    _loading = YES;
    NSUInteger generation = _generation;
    dispatch_async(_requests, ^{
        NSDictionary *reply = IDHSessionRequest(@{@"action":@"app_settings_get", @"bundleId":self->_bundleId});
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
                    self->_draft = (NSMutableDictionary *)policyCopy(reply[@"settings"]);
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
    return 4 + (NSInteger)[_snapshot[@"catalogue"] count];
}
- (NSDictionary *)groupAt:(NSInteger)section { return _snapshot[@"catalogue"][section - 1]; }
- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    if (section == 0) return 3;
    if (section > (NSInteger)[_snapshot[@"catalogue"] count]) return section==(NSInteger)[_snapshot[@"catalogue"] count]+1 ? 2 : section==(NSInteger)[_snapshot[@"catalogue"] count]+2 ? 3 : 1;
    NSDictionary *group = [self groupAt:section];
    return 1 + ([_expanded containsObject:group[@"id"]] ? (NSInteger)[group[@"leaves"] count] : 0);
}
- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section {
    if (section == 0) return _error ?: ([self dirty] ? @"有未保存更改；不会因刷新或返回自动应用。" : captureStatus(_snapshot));
    if (section>(NSInteger)[_snapshot[@"catalogue"] count]) return @"修改先进入当前App草稿；保存完整配置后生效，不会自动重启应用。";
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
        cell.textLabel.text = @[@"Hook与应用设置",@"导入配置 JSON",@"导出已保存配置"][indexPath.row];
        cell.detailTextLabel.text = indexPath.row==0?_bundleId:indexPath.row==1?@"选择当前版本JSON和需要导入的板块":@"完整当前版本配置，不含未保存草稿";
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
        return cell;
    }
    if (indexPath.section>(NSInteger)[_snapshot[@"catalogue"] count]) {
        NSInteger extra=indexPath.section-(NSInteger)[_snapshot[@"catalogue"] count]-1;
        cell.textLabel.text=(extra==0?@[@"加解密噪声规则",@"系统噪声规则"]:extra==1?@[@"越狱痕迹隐藏",@"反调试绕过",@"设备信息伪装"]:@[@"日志保留与滚动"])[indexPath.row];
        cell.accessoryType=UITableViewCellAccessoryDisclosureIndicator;return cell;
    }
    NSDictionary *group = [self groupAt:indexPath.section];
    BOOL leaf = indexPath.row > 0;
    NSDictionary *item = leaf ? group[@"leaves"][indexPath.row - 1] : group;
    NSDictionary *selected=_draft[@"capture"][@"groups"][group[@"id"]];
    UISwitch *toggle = [UISwitch new];
    toggle.on = leaf?[selected[@"leaves"][item[@"id"]] boolValue]:[selected[@"enabled"] boolValue];
    toggle.enabled = _draft && !_working && (!leaf || [_draft[@"capture"][@"groups"][group[@"id"]][@"enabled"] boolValue]);
    toggle.tag = indexPath.section * 1000 + indexPath.row;
    toggle.accessibilityLabel = [item[@"title"] stringByAppendingString:@" 采集开关"];
    [toggle addTarget:self action:@selector(toggle:) forControlEvents:UIControlEventValueChanged];
    cell.accessoryView = toggle;
    cell.indentationLevel = leaf ? 1 : 0;
    cell.textLabel.text = item[@"title"];
    cell.detailTextLabel.text = !leaf && [group[@"leaves"] count] ?
        ([_expanded containsObject:group[@"id"]] ? @"轻点收起细分项" : @"轻点展开细分项") :
        [NSString stringWithFormat:@"%lu 个绑定方法 · 轻点查看", (unsigned long)[item[@"methods"] count]];
    if (leaf && ![_draft[@"capture"][@"groups"][group[@"id"]][@"enabled"] boolValue]) cell.detailTextLabel.text = @"本组已关闭，子项选择仍保留 · 轻点查看方法";
    return cell;
}

- (void)toggle:(UISwitch *)toggle {
    NSInteger section = toggle.tag / 1000, row = toggle.tag % 1000;
    NSDictionary *group = [self groupAt:section];
    NSDictionary *item = row ? group[@"leaves"][row - 1] : group;
    if (row) _draft[@"capture"][@"groups"][group[@"id"]][@"leaves"][item[@"id"]]=@(toggle.on);
    else _draft[@"capture"][@"groups"][group[@"id"]][@"enabled"]=@(toggle.on);
    [self updateSave]; [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:section] withRowAnimation:UITableViewRowAnimationNone];
    [self.tableView reloadSections:[NSIndexSet indexSetWithIndex:0] withRowAnimation:UITableViewRowAnimationNone];
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (!indexPath.section) {if(indexPath.row==1)[self importJSON];else if(indexPath.row==2)[self exportJSON];return;}
    if (indexPath.section>(NSInteger)[_snapshot[@"catalogue"] count]) {[self editOtherSettings:indexPath];return;}
    NSDictionary *group = [self groupAt:indexPath.section];
    if (!indexPath.row && [group[@"leaves"] count]) {
        if ([_expanded containsObject:group[@"id"]]) [_expanded removeObject:group[@"id"]]; else [_expanded addObject:group[@"id"]];
        [tableView reloadSections:[NSIndexSet indexSetWithIndex:indexPath.section] withRowAnimation:UITableViewRowAnimationAutomatic]; return;
    }
    NSDictionary *item = indexPath.row ? group[@"leaves"][indexPath.row - 1] : group;
    UIViewController *detail = [UIViewController new]; detail.title = item[@"title"];
    UITextView *text = [UITextView new]; text.editable = NO;
    text.font = [UIFont preferredFontForTextStyle:UIFontTextStyleBody]; text.adjustsFontForContentSizeCategory = YES;
    NSMutableString *body = [NSMutableString stringWithString:@"声明方法；回执只确认原入口，不代表每个调用路径已覆盖或已命中。\n\n"];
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
    NSDictionary *policy = policyCopy(_draft), *base = policyCopy(_snapshot[@"settings"]);
    NSDictionary *request = @{@"action":@"app_settings_set", @"bundleId":_bundleId,
        @"settings":@{@"revision":_snapshot[@"revision"] ?: @"0", @"settings":policy,@"processGenerations":_snapshot[@"processGenerations"] ?: @[]}};
    dispatch_async(_requests, ^{
        NSDictionary *reply = IDHSessionRequest(request);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_working = NO;
            if ([reply[@"ok"] boolValue]) {
                self->_snapshot = reply; self->_draft = (NSMutableDictionary *)policyCopy(reply[@"settings"]); self->_error = nil;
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
        self->_snapshot = latest; self->_draft = (NSMutableDictionary *)policyCopy(latest[@"settings"]); self->_error = nil;
        [self updateSave]; [self.tableView reloadData];
    }]];
    [alert addAction:[UIAlertAction actionWithTitle:@"合并我的更改" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action) {
        NSMutableDictionary *merged = (NSMutableDictionary *)policyCopy(latest[@"settings"]);
        if (!merged) return;
        merged=mergeSettings(base,draft,merged);
        self->_snapshot = latest; self->_draft = merged; self->_error = @"已合并，检查后请重新保存。";
        [self updateSave]; [self.tableView reloadData];
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)editOtherSettings:(NSIndexPath *)path {
    if (!_draft || _working) return;_generation++;
    NSInteger extra=path.section-(NSInteger)[_snapshot[@"catalogue"] count]-1;NSMutableDictionary *record;NSArray *fields;NSString *title;
    if (extra==0) {record=_draft[@"noise"][path.row==0?@"crypto":@"sys"];title=path.row==0?@"加解密噪声":@"系统噪声";fields=@[@{@"key":@"enabled",@"title":@"启用过滤",@"type":@"bool"},@{@"key":@"patterns",@"title":@"匹配规则（每行一条）",@"type":@"list"}];}
    else if(extra==1) {
        NSString *key=@[@"jb",@"anti_debug",@"device"][path.row];record=_draft[@"spoof"][key];title=@[@"越狱痕迹隐藏",@"反调试绕过",@"设备信息伪装"][path.row];
        NSMutableArray *rows=[NSMutableArray arrayWithObject:@{@"key":@"on",@"title":@"启用",@"type":@"bool"}];
        NSArray *keys=path.row==0?@[@"paths",@"schemes",@"images"]:path.row==2?@[@"hw_machine",@"hw_model",@"os_version",@"device_name",@"idfv",@"idfa"]:@[];
        NSArray *titles=path.row==0?@[@"隐藏路径（每行一条）",@"隐藏Scheme（每行一条）",@"镜像关键词（每行一条）"]:path.row==2?@[@"硬件型号",@"内部机型",@"系统版本",@"设备名称",@"IDFV",@"IDFA"]:@[];
        for(NSUInteger i=0;i<keys.count;i++)[rows addObject:@{@"key":keys[i],@"title":titles[i],@"type":path.row==0?@"list":@"string"}];fields=rows;
    } else {record=_draft[@"logging"];title=@"日志保留";fields=@[@{@"key":@"maxEntries",@"title":@"每类内存条数（1至20000）",@"type":@"number"},@{@"key":@"maxFileBytes",@"title":@"单文件字节上限（0不限；另留3个备份）",@"type":@"number"}];}
    DHSettingFieldsController *editor=[[DHSettingFieldsController alloc] initWithStyle:UITableViewStyleInsetGrouped];editor.title=title;editor.record=record;editor.fields=fields;__weak typeof(self) weakSelf=self;
    editor.updateField=^BOOL(NSString *key,id value){typeof(self) strongSelf=weakSelf;if(!strongSelf)return NO;id old=record[key];record[key]=value;if(!DHAppSettingsValidate(strongSelf->_draft)){record[key]=old;return NO;}[strongSelf updateSave];return YES;};
    if (extra==1 && path.row==2) {
        __weak DHSettingFieldsController *weakEditor=editor;
        editor.navigationItem.rightBarButtonItem=[[UIBarButtonItem alloc] initWithTitle:@"随机草稿" style:UIBarButtonItemStylePlain target:nil action:nil];
        editor.navigationItem.rightBarButtonItem.primaryAction=[UIAction actionWithTitle:@"随机草稿" image:nil identifier:nil handler:^(__unused UIAction *action) {
            typeof(self) strongSelf=weakSelf;DHSettingFieldsController *visible=weakEditor;
            if(!strongSelf || !visible || strongSelf->_working)return;
            NSDictionary *saved=policyCopy(record);[record addEntriesFromDictionary:DHDeviceProfileGenerate()[@"profile"]];
            if(!DHAppSettingsValidate(strongSelf->_draft)){[record removeAllObjects];[record addEntriesFromDictionary:saved];return;}
            [strongSelf updateSave];[visible.tableView reloadData];
        }];
        UILabel *note=[UILabel new];note.text=@"随机生成六个草稿字段；不会自动启用或保存。检查后返回上一页保存配置。";note.numberOfLines=0;note.font=[UIFont preferredFontForTextStyle:UIFontTextStyleFootnote];note.textColor=UIColor.secondaryLabelColor;CGFloat width=self.view.bounds.size.width;CGFloat height=MAX(80,[note sizeThatFits:CGSizeMake(width-40,CGFLOAT_MAX)].height+24);UIView *footer=[[UIView alloc] initWithFrame:CGRectMake(0,0,width,height)];note.frame=CGRectInset(footer.bounds,20,12);note.autoresizingMask=UIViewAutoresizingFlexibleWidth|UIViewAutoresizingFlexibleHeight;[footer addSubview:note];editor.tableView.tableFooterView=footer;
    }
    [self.navigationController pushViewController:editor animated:YES];
}
- (void)importJSON {
    if(_working || !_draft)return;UIDocumentPickerViewController *picker=[[UIDocumentPickerViewController alloc] initForOpeningContentTypes:@[UTTypeJSON] asCopy:YES];picker.delegate=self;[self presentViewController:picker animated:YES completion:nil];
}
- (void)documentPicker:(__unused UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    if(_pendingExportURL) {
        [NSFileManager.defaultManager removeItemAtURL:_pendingExportURL error:NULL];_pendingExportURL=nil;
        return;
    }
    NSURL *url=urls.firstObject;if(!url || !_draft)return;NSData *data=[NSData dataWithContentsOfURL:url];id document=data.length && data.length<=128*1024?[NSJSONSerialization JSONObjectWithData:data options:0 error:NULL]:nil;
    NSDictionary *checked=DHAppSettingsValidate(document);if(!checked){_error=@"请选择当前版本的完整配置JSON；旧版本、无效字段或超限内容不会转换。";[self.tableView reloadData];return;}
    _generation++;DHImportSectionsController *selection=[[DHImportSectionsController alloc] initWithStyle:UITableViewStyleInsetGrouped];__weak typeof(self) weakSelf=self;
    selection.previewSections=^NSString *(NSArray *sections){
        typeof(self) strongSelf=weakSelf;if(!strongSelf)return @"设置页已关闭，取消导入。";
        NSDictionary *labels=@{@"capture":@"Hook采集",@"noise":@"噪声",@"spoof":@"伪装",@"logging":@"日志"};
        NSMutableArray *names=[NSMutableArray array];NSUInteger changed=0,overwritten=0;
        for(NSString *key in sections){[names addObject:labels[key] ?: key];BOOL replaces=![strongSelf->_draft[key] isEqual:checked[key]];changed+=replaces;overwritten+=replaces && ![strongSelf->_draft[key] isEqual:strongSelf->_snapshot[@"settings"][key]];}
        return [NSString stringWithFormat:@"所选板块：%@。将替换%lu个板块，其中%lu个含未保存修改。其他板块保留。仅载入本地草稿，不保存到设备。",[names componentsJoinedByString:@"、"],(unsigned long)changed,(unsigned long)overwritten];
    };
    selection.applySections=^(NSArray *sections){typeof(self) strongSelf=weakSelf;if(!strongSelf)return;NSDictionary *next=DHAppSettingsImportSections(strongSelf->_draft,checked,sections);if(next){strongSelf->_draft=(NSMutableDictionary *)policyCopy(next);strongSelf->_error=@"已载入草稿，检查后保存才会生效。";[strongSelf updateSave];[strongSelf.tableView reloadData];}};
    [self.navigationController pushViewController:selection animated:YES];
}
- (void)documentPickerWasCancelled:(__unused UIDocumentPickerViewController *)controller {
    if(_pendingExportURL){[NSFileManager.defaultManager removeItemAtURL:_pendingExportURL error:NULL];_pendingExportURL=nil;}
}
- (void)exportJSON {
    if(_working || _pendingExportURL || self.presentedViewController)return;
    NSDictionary *settings=DHAppSettingsValidate(_snapshot[@"settings"]);if(!settings)return;
    NSData *data=[NSJSONSerialization dataWithJSONObject:settings options:NSJSONWritingPrettyPrinted error:NULL];
    NSString *name=[NSString stringWithFormat:@"%@-idh-settings-%@.json",_bundleId,NSUUID.UUID.UUIDString];
    NSURL *url=[NSURL fileURLWithPath:[NSTemporaryDirectory() stringByAppendingPathComponent:name]];
    if(!data || ![data writeToURL:url options:NSDataWritingAtomic error:NULL]){_error=@"无法创建导出文件，请重试。";[self.tableView reloadData];return;}
    _pendingExportURL=url;
    // This action saves a configuration file, not a general share/AirDrop operation.
    UIDocumentPickerViewController *picker=[[UIDocumentPickerViewController alloc] initForExportingURLs:@[url] asCopy:YES];
    picker.delegate=self;[self presentViewController:picker animated:YES completion:nil];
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
