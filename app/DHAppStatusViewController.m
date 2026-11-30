#import "DHAppStatusViewController.h"
#import "DHDeviceClient.h"
#import "DHManagerState.h"

@implementation DHAppStatusViewController {
    NSString *_bundle; NSDictionary *_settings; NSSet *_scope; NSString *_error;
    dispatch_queue_t _requests; BOOL _loading; BOOL _working;
}
- (instancetype)initWithBundleId:(NSString *)bundleId name:(NSString *)name {
    if((self=[super initWithStyle:UITableViewStyleInsetGrouped])){
        _bundle=[bundleId copy];self.title=name.length?name:bundleId;_scope=[NSSet set];
        _requests=dispatch_queue_create("com.iosdecrypthub.manager.app-status",DISPATCH_QUEUE_SERIAL);
    }return self;
}
- (void)viewDidLoad {
    [super viewDidLoad];self.tableView.rowHeight=UITableViewAutomaticDimension;self.tableView.estimatedRowHeight=58;
    self.navigationItem.rightBarButtonItem=[[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(refresh)];
}
- (void)viewWillAppear:(BOOL)animated { [super viewWillAppear:animated];[self refresh]; }
- (void)refresh {
    if(_loading||_working)return;_loading=YES;
    dispatch_async(_requests,^{
        NSDictionary *scopeReply=DHDeviceRequest(@"get_injection_scope",@{});
        NSDictionary *settingsReply=DHDeviceRequest(@"get_app_settings",@{@"bundleId":self->_bundle});
        NSDictionary *scope=DHDeviceResponseData(scopeReply),*settings=DHDeviceResponseData(settingsReply);
        dispatch_async(dispatch_get_main_queue(),^{
            self->_loading=NO;
            if([scope[@"scope"] isKindOfClass:NSArray.class] && [settings[@"bundleId"] isEqual:self->_bundle] && [settings[@"processes"] isKindOfClass:NSArray.class]){
                self->_scope=[NSSet setWithArray:scope[@"scope"]];self->_settings=settings;self->_error=nil;
            }else self->_error=!scope?DHDeviceErrorText(scopeReply):(!settings?DHDeviceErrorText(settingsReply):@"设备返回了不匹配的应用状态");
            [self.tableView reloadData];
        });
    });
}
- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView{return 3;}
- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section{return section==0?3:section==1?MAX((NSUInteger)1,[_settings[@"processes"] count]):2;}
- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section{return @[@"应用状态",@"已登记引擎",@"恢复操作"][section];}
- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section{
    if(section==0)return _error?:@"注入开关只控制后续加载，不会自动重启应用，也不代表已卸载当前引擎。";
    return section==2?@"Hook细分、记录分析和导出请在电脑面板操作。停止应用会结束该进程内的全部任务，不删除已保存配置和记录。":nil;
}
- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)path{
    UITableViewCell *cell=[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    cell.textLabel.font=[UIFont preferredFontForTextStyle:UIFontTextStyleBody];cell.detailTextLabel.font=[UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
    cell.textLabel.adjustsFontForContentSizeCategory=YES;cell.detailTextLabel.adjustsFontForContentSizeCategory=YES;cell.detailTextLabel.numberOfLines=0;
    cell.selectionStyle=UITableViewCellSelectionStyleNone;
    if(path.section==0){
        cell.textLabel.text=@[@"Bundle ID",@"允许后续注入",@"配置生效状态"][path.row];
        if(path.row==0)cell.detailTextLabel.text=_bundle;
        else if(path.row==1){UISwitch *sw=[UISwitch new];sw.on=[_scope containsObject:_bundle];sw.enabled=_settings&&!_error&&!_working&&!_loading;sw.accessibilityLabel=@"允许此应用后续注入";[sw addTarget:self action:@selector(changeScope:) forControlEvents:UIControlEventValueChanged];cell.accessoryView=sw;}
        else{NSDictionary *labels=@{@"applied":@"当前已登记引擎已应用",@"pending":@"已保存，等待引擎确认",@"offline":@"已保存，当前无在线引擎",@"saved":@"已保存"};NSString *status=_settings[@"status"]?:@"";cell.detailTextLabel.text=_error?@"未确认":labels[status]?:status?:@"正在读取…";}
    }else if(path.section==1){
        NSArray *processes=_settings[@"processes"];
        if(!processes.count){cell.textLabel.text=@"当前没有已登记引擎";cell.detailTextLabel.text=@"这不等同于应用未运行";}
        else{NSDictionary *p=processes[path.row];cell.textLabel.text=[NSString stringWithFormat:@"PID %@ · %@",p[@"pid"]?:@"?",p[@"agentBuild"]?:@"未知版本"];cell.detailTextLabel.text=[NSString stringWithFormat:@"%@\n%@",[p[@"applied"] boolValue]?@"配置已确认":@"配置尚未确认",p[@"processGeneration"]?:@"未知进程代"];}
    }else{
        cell.textLabel.text=path.row==0?@"重新启动应用":@"停止应用";
        cell.textLabel.textColor=path.row==0?self.view.tintColor:UIColor.systemRedColor;
        if(_settings&&!_error&&!_working&&!_loading)cell.selectionStyle=UITableViewCellSelectionStyleDefault;
        else cell.textLabel.textColor=UIColor.tertiaryLabelColor;
    }
    return cell;
}
- (void)changeScope:(UISwitch *)sender {
    BOOL enabled=sender.on;sender.enabled=NO;_working=YES;
    dispatch_async(_requests,^{
        NSDictionary *reply=DHDeviceRequest(@"set_injection_scope",@{@"add":enabled?@[self->_bundle]:@[],@"remove":enabled?@[]:@[self->_bundle]});
        dispatch_async(dispatch_get_main_queue(),^{self->_working=NO;if(!DHDeviceResponseData(reply))[self showError:DHDeviceErrorText(reply)];[self refresh];});
    });
}
- (void)showError:(NSString *)message {
    UIAlertController *alert=[UIAlertController alertControllerWithTitle:@"操作未完成" message:message preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleCancel handler:nil]];[self presentViewController:alert animated:YES completion:nil];
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)path {
    [tableView deselectRowAtIndexPath:path animated:YES];if(path.section!=2||!_settings||_error||_working||_loading)return;
    BOOL stop=path.row==1;
    UIAlertController *alert=[UIAlertController alertControllerWithTitle:stop?@"停止此应用？":@"重新启动此应用？" message:stop?@"会结束应用和进程内任务，不会删除配置或历史记录。":@"会结束并重新打开应用，按当前注入许可加载。" preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    NSArray *generations=DHManagerProcessGenerations(_settings[@"processes"]);
    [alert addAction:[UIAlertAction actionWithTitle:stop?@"停止应用":@"重新启动" style:UIAlertActionStyleDestructive handler:^(__unused UIAlertAction *action){
        self->_working=YES;[self.tableView reloadData];
        dispatch_async(self->_requests,^{
            NSDictionary *reply=DHDeviceRequest(stop?@"stop_app":@"relaunch_app",@{@"bundleId":self->_bundle,@"processGenerations":generations});
            dispatch_async(dispatch_get_main_queue(),^{self->_working=NO;if(!DHDeviceResponseData(reply))[self showError:DHDeviceErrorText(reply)];[self refresh];});
        });
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}
@end
