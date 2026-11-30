// Connection and recovery surface; all control goes to the local device service.
#import "DHStatusViewController.h"
#import "DHConfigStore.h"
#import "../src/session/idh_session_ipc.h"
#include <ifaddrs.h>
#include <arpa/inet.h>
#include <net/if.h>

static NSArray<NSString *> *deviceLANAddresses(void) {
    struct ifaddrs *head=NULL;NSMutableSet *addresses=[NSMutableSet set];
    if(getifaddrs(&head)==0){
        for(struct ifaddrs *p=head;p;p=p->ifa_next){
            if(!p->ifa_addr||p->ifa_addr->sa_family!=AF_INET||!(p->ifa_flags&IFF_UP)||(p->ifa_flags&IFF_LOOPBACK))continue;
            NSString *name=[NSString stringWithUTF8String:p->ifa_name];
            if(![name hasPrefix:@"en"]&&! [name hasPrefix:@"bridge"])continue;
            char buffer[INET_ADDRSTRLEN];
            if(inet_ntop(AF_INET,&((struct sockaddr_in *)p->ifa_addr)->sin_addr,buffer,sizeof(buffer)))
                [addresses addObject:[NSString stringWithFormat:@"%s:%d",buffer,IDH_SESSION_PORT]];
        }
        freeifaddrs(head);
    }
    return [[addresses allObjects] sortedArrayUsingSelector:@selector(compare:)];
}

@interface DHStatusViewController () <UIDocumentPickerDelegate>
@end

@implementation DHStatusViewController {
    NSDictionary *_status;NSArray<NSString *> *_addresses;NSString *_error;
    dispatch_queue_t _requests;NSTimer *_timer;BOOL _loading;BOOL _working;BOOL _loaded;
    NSURL *_diagnosticURL;UIDocumentPickerViewController *_diagnosticPicker;NSString *_diagnosticMessage;
}
- (instancetype)init {
    if((self=[super initWithStyle:UITableViewStyleInsetGrouped])){
        self.title=@"连接";_addresses=@[];
        _requests=dispatch_queue_create("com.iosdecrypthub.manager.connection",DISPATCH_QUEUE_SERIAL);
    }return self;
}
- (void)viewDidLoad {
    [super viewDidLoad];self.tableView.rowHeight=UITableViewAutomaticDimension;self.tableView.estimatedRowHeight=64;
    self.navigationItem.rightBarButtonItem=[[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh target:self action:@selector(refresh)];
}
- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];[self refresh];__weak typeof(self) weakSelf=self;
    _timer=[NSTimer scheduledTimerWithTimeInterval:3 repeats:YES block:^(__unused NSTimer *t){[weakSelf refresh];}];
}
- (void)viewDidDisappear:(BOOL)animated {[super viewDidDisappear:animated];[_timer invalidate];_timer=nil;}
- (void)refresh {
    if(_loading||_working)return;_loading=YES;
    dispatch_async(_requests,^{
        NSDictionary *status=IDHSessionRequest(@{@"action":@"registrations"});NSArray *addresses=deviceLANAddresses();
        dispatch_async(dispatch_get_main_queue(),^{
            self->_loading=NO;self->_loaded=YES;
            if([status[@"ok"] boolValue]&&[status[@"apiStatus"] isKindOfClass:NSString.class]){
                self->_status=status;self->_addresses=addresses;self->_error=nil;
            }else self->_error=@"无法读取当前设备服务状态；上次结果仅供参考";
            [self.tableView reloadData];
        });
    });
}
- (void)perform:(NSDictionary *)message {
    if(_working)return;_working=YES;[self.tableView reloadData];
    dispatch_async(_requests,^{
        NSDictionary *reply=IDHSessionRequest(message);
        dispatch_async(dispatch_get_main_queue(),^{
            self->_working=NO;
            if(![reply[@"ok"] boolValue]){
                NSString *code=[reply[@"error"] isKindOfClass:NSString.class]?reply[@"error"]:@"device_unavailable";
                UIAlertController *alert=[UIAlertController alertControllerWithTitle:@"设置结果未确认" message:code preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleCancel handler:nil]];[self presentViewController:alert animated:YES completion:nil];
            }
            [self refresh];
        });
    });
}
- (NSInteger)numberOfSectionsInTableView:(__unused UITableView *)tableView{return 3;}
- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(NSInteger)section{return section==0?3:section==1?3:2;}
- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(NSInteger)section{return @[@"连接电脑",@"设备状态",@"高级"][section];}
- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(NSInteger)section{
    if(section==0)return @"地址属于本设备服务，不是电脑浏览器面板。局域网开启后信任同网段客户端；USB不需要开启局域网。";
    if(section==1)return _error;
    return @"关闭记录通道不代表卸载引擎或结束运行任务；需要止损时，在应用状态中明确停止应用。";
}
- (UITableViewCell *)tableView:(__unused UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)path{
    UITableViewCell *cell=[[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:nil];
    cell.textLabel.font=[UIFont preferredFontForTextStyle:UIFontTextStyleBody];cell.detailTextLabel.font=[UIFont preferredFontForTextStyle:UIFontTextStyleCaption1];
    cell.textLabel.adjustsFontForContentSizeCategory=YES;cell.detailTextLabel.adjustsFontForContentSizeCategory=YES;cell.detailTextLabel.numberOfLines=0;cell.selectionStyle=UITableViewCellSelectionStyleNone;
    if(path.section==0){
        if(path.row==0){cell.textLabel.text=@"USB连接（推荐）";cell.detailTextLabel.text=@"在电脑面板的设备管理中添加USB设备";}
        else if(path.row==1){cell.textLabel.text=@"允许局域网连接";UISwitch *toggle=[UISwitch new];toggle.on=[_status[@"remoteListen"] boolValue];toggle.enabled=_status&&!_error&&!_working;toggle.accessibilityLabel=@"允许局域网连接";[toggle addTarget:self action:@selector(toggleRemote:) forControlEvents:UIControlEventValueChanged];cell.accessoryView=toggle;}
        else{
            cell.textLabel.text=@"复制设备连接地址";
            BOOL available=_status&&!_error&&[_status[@"remoteListen"] boolValue]&&[_status[@"apiStatus"] isEqual:@"listening"]&&_addresses.count;
            cell.detailTextLabel.text=available?[_addresses componentsJoinedByString:@"\n"]:![_status[@"remoteListen"] boolValue]?@"局域网连接未开启":@"暂无可用局域网地址";
            if(available){cell.selectionStyle=UITableViewCellSelectionStyleDefault;cell.accessoryType=UITableViewCellAccessoryDisclosureIndicator;}
        }
    }else if(path.section==1){
        cell.textLabel.text=@[@"设备服务",@"已安装版本",@"已登记引擎"][path.row];
        if(path.row==0){NSDictionary *labels=@{@"listening":@"可连接",@"port_busy":@"端口被占用",@"starting":@"正在启动"};cell.detailTextLabel.text=_error?@"当前状态未确认":!_loaded?@"正在读取…":labels[_status[@"apiStatus"]]?:@"服务异常";}
        else if(path.row==1)cell.detailTextLabel.text=DHReadEngineMeta()[@"version"]?:@"未知";
        else cell.detailTextLabel.text=_error?@"未确认":[NSString stringWithFormat:@"%lu",(unsigned long)[_status[@"agents"] count]];
    }else{
        if(path.row==0){cell.textLabel.text=@"设备记录通道";UISwitch *toggle=[UISwitch new];toggle.on=[_status[@"modeEnabled"] boolValue];toggle.enabled=_status&&!_error&&!_working;toggle.accessibilityLabel=@"设备记录通道";[toggle addTarget:self action:@selector(toggleMode:) forControlEvents:UIControlEventValueChanged];cell.accessoryView=toggle;}
        else{cell.textLabel.text=@"导出状态诊断";cell.detailTextLabel.text=_diagnosticMessage?:@"仅连接状态与引擎身份，不包含采集内容";if(_status&&!_diagnosticURL){cell.selectionStyle=UITableViewCellSelectionStyleDefault;cell.accessoryType=UITableViewCellAccessoryDisclosureIndicator;}}
    }
    return cell;
}
- (void)toggleMode:(UISwitch *)sender{[self perform:@{@"action":@"set_mode",@"enabled":@(sender.on)}];}
- (void)toggleRemote:(UISwitch *)sender{
    if(!sender.on){[self perform:@{@"action":@"set_remote_listen",@"enabled":@NO}];return;}
    sender.on=NO;
    UIAlertController *alert=[UIAlertController alertControllerWithTitle:@"允许局域网客户端访问？" message:@"这会开放本设备服务给同网段客户端，不包含额外账户认证。仅在可信网络开启。" preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"允许" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *action){[self perform:@{@"action":@"set_remote_listen",@"enabled":@YES}];}]];
    [self presentViewController:alert animated:YES completion:nil];
}
- (void)showDiagnosticExportError:(NSString *)message {
    _diagnosticMessage=message?:@"无法完成状态诊断导出";[self.tableView reloadData];
    UIAlertController *alert=[UIAlertController alertControllerWithTitle:@"状态诊断导出未完成" message:_diagnosticMessage preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}
- (void)exportDiagnostics {
    if(!_status||_diagnosticURL)return;
    NSDictionary *report=@{@"deviceStatus":_status,@"readError":_error?:@"",@"installedVersion":DHReadEngineMeta()[@"version"]?:@"unknown"};
    if(![NSJSONSerialization isValidJSONObject:report]){[self showDiagnosticExportError:@"状态快照无法编码为JSON，请刷新后重试"];return;}
    NSError *error=nil;
    NSData *data=[NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted error:&error];
    if(!data){[self showDiagnosticExportError:[NSString stringWithFormat:@"无法编码状态诊断：%@",error.localizedDescription?:@"未知错误"]];return;}
    NSString *temporary=NSTemporaryDirectory();
    if(!temporary.length||!temporary.isAbsolutePath){[self showDiagnosticExportError:@"无法获取本应用的临时目录，请稍后重试"];return;}
    NSURL *url=[NSURL fileURLWithPath:[temporary stringByAppendingPathComponent:[NSString stringWithFormat:@"IDH-device-status-%@.json",NSUUID.UUID.UUIDString]]];
    if(![data writeToURL:url options:NSDataWritingAtomic error:&error]){
        [NSFileManager.defaultManager removeItemAtURL:url error:NULL];
        [self showDiagnosticExportError:[NSString stringWithFormat:@"无法写入状态诊断文件：%@",error.localizedDescription?:@"未知错误"]];return;
    }
    // This action exports one JSON file; it does not enumerate unrelated share
    // activities (the independently observed crash was in AirDrop icon loading).
    UIDocumentPickerViewController *picker=[[UIDocumentPickerViewController alloc] initForExportingURLs:@[url] asCopy:YES];
    picker.delegate=self;_diagnosticURL=url;_diagnosticPicker=picker;
    _diagnosticMessage=@"请选择状态诊断文件的保存位置";[self.tableView reloadData];
    [self presentViewController:picker animated:YES completion:nil];
}
- (void)finishDiagnosticExportForPicker:(UIDocumentPickerViewController *)picker urls:(NSArray<NSURL *> *)urls cancelled:(BOOL)cancelled {
    if(picker!=_diagnosticPicker)return;
    NSURL *source=_diagnosticURL;_diagnosticURL=nil;_diagnosticPicker=nil;
    NSError *error=nil;
    BOOL cleaned=!source||[NSFileManager.defaultManager removeItemAtURL:source error:&error];
    if(!cleaned&&[error.domain isEqual:NSCocoaErrorDomain]&&error.code==NSFileNoSuchFileError)cleaned=YES;
    if(!cleaned){
        NSString *state=cancelled?@"已取消导出":urls.count?@"文件已导出":@"未收到文件保存结果";
        [self showDiagnosticExportError:[NSString stringWithFormat:@"%@，但本次临时文件清理失败：%@",state,error.localizedDescription?:@"未知错误"]];return;
    }
    if(!cancelled&&!urls.count){[self showDiagnosticExportError:@"未收到文件保存结果，请重试"];return;}
    _diagnosticMessage=cancelled?@"已取消状态诊断导出":@"状态诊断已导出到所选位置";
    [self.tableView reloadData];UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification,_diagnosticMessage);
}
- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    if(controller!=_diagnosticPicker)return;
    [controller dismissViewControllerAnimated:YES completion:^{[self finishDiagnosticExportForPicker:controller urls:urls cancelled:NO];}];
}
- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    if(controller!=_diagnosticPicker)return;
    [controller dismissViewControllerAnimated:YES completion:^{[self finishDiagnosticExportForPicker:controller urls:@[] cancelled:YES];}];
}
- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)path{
    [tableView deselectRowAtIndexPath:path animated:YES];
    if(path.section==0&&path.row==2&&!_error&&[_status[@"remoteListen"] boolValue]&&[_status[@"apiStatus"] isEqual:@"listening"]&&_addresses.count){
        UIPasteboard.generalPasteboard.string=[_addresses componentsJoinedByString:@"\n"];
        UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification,@"设备连接地址已复制");
    }else if(path.section==2&&path.row==1&&_status)[self exportDiagnostics];
}
@end
