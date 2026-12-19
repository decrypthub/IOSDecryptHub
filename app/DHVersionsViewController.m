// DHVersionsViewController.m — 历史版本：列出已发布版本，可安装指定版本（Paper 质感 + 原生 iOS）
//
// 不做"恢复到上一个版本"这种常驻按钮：那是把内部机制当功能卖。用户要的是
// "我想回到某个具体版本" —— 给列表，让他自己挑。

#import "DHVersionsViewController.h"
#import "DHConfigStore.h"
#import "DHDesignSystem.h"
#import "dh_shared.h"

@interface DHVersionsViewController ()
@property (nonatomic, copy) NSArray<NSDictionary *> *releases;
@property (nonatomic, copy, nullable) NSString *currentVersion;
@property (nonatomic, copy, nullable) NSString *errorText;
@property (nonatomic, assign) BOOL loading;
@end

@implementation DHVersionsViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"历史版本";
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
    DHConfigureTableView(self.tableView);
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 58;
    [self.tableView registerClass:DHSettingRowCell.class forCellReuseIdentifier:@"v"];

    self.refreshControl = [[UIRefreshControl alloc] init];
    self.refreshControl.tintColor = DHColorInkSoft();
    [self.refreshControl addTarget:self action:@selector(load) forControlEvents:UIControlEventValueChanged];

    NSDictionary *meta = DHReadEngineMeta();
    NSString *current = meta[@"version"];
    self.currentVersion = [current isKindOfClass:[NSString class]] ? current : nil;
    [self load];
}

- (void)load {
    self.loading = YES;
    self.errorText = nil;
    [self.tableView reloadData];
    DHFetchReleases(^(NSArray<NSDictionary *> *_Nullable releases, NSError *_Nullable error) {
        self.loading = NO;
        [self.refreshControl endRefreshing];
        if (error) self.errorText = error.localizedDescription;
        self.releases = releases ?: @[];
        [self.tableView reloadData];
    });
}

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(__unused NSInteger)section {
    if (self.errorText || self.releases.count == 0) return 1;
    return (NSInteger)self.releases.count;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(__unused NSInteger)section {
    return self.releases.count > 0 ? @"已发布的完整包版本" : nil;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(__unused NSInteger)section {
    if (self.errorText) return nil;
    return self.releases.count > 0
        ? @"安装或回退均由包管理器完成，管理器、服务和引擎随整包一起更新。" : nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    DHSettingRowCell *cell = [tableView dequeueReusableCellWithIdentifier:@"v" forIndexPath:indexPath];
    if (self.errorText) {
        [cell configureWithSymbol:@"exclamationmark.triangle.fill"
                             tone:DHStatusToneDanger
                            title:@"读取版本列表失败"
                         subtitle:self.errorText];
        return cell;
    }
    if (self.releases.count == 0) {
        [cell configureWithSymbol:(self.loading ? nil : @"clock.arrow.circlepath")
                             tone:DHStatusToneNeutral
                            title:(self.loading ? @"正在读取版本列表…" : @"暂无已发布版本")
                         subtitle:(self.loading ? @"从官方发布列表获取完整包信息" : @"下拉可重新刷新")];
        [cell showSpinner:self.loading];
        return cell;
    }

    NSDictionary *item = self.releases[indexPath.row];
    NSString *version = [item[@"version"] isKindOfClass:NSString.class] ? item[@"version"] : @"—";
    NSString *date = [item[@"date"] isKindOfClass:NSString.class] ? item[@"date"] : nil;
    BOOL isCurrent = self.currentVersion.length && [version isEqualToString:self.currentVersion];

    [cell configureWithSymbol:(isCurrent ? @"tag.fill" : @"tag")
                         tone:(isCurrent ? DHStatusTonePositive : DHStatusToneNeutral)
                        title:version
                     subtitle:date];
    cell.titleLabel.font = DHFontMonoBody();
    if (isCurrent) {
        [cell showStatusPill:@"当前版本" tone:DHStatusTonePositive showDot:YES];
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
    } else {
        [cell showChevron:YES];
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (self.releases.count == 0 || indexPath.row >= (NSInteger)self.releases.count) return;
    NSDictionary *item = self.releases[indexPath.row];
    NSString *version = item[@"version"];
    if (self.currentVersion.length && [version isEqualToString:self.currentVersion]) return;

    DHHapticLight();
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"在包管理器中选择版本"
        message:@"打开 Sileo 或 Zebra，在包详情的可用版本中选择需要的完整包。"
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    [alert addAction:[UIAlertAction actionWithTitle:@"打开" style:UIAlertActionStyleDefault handler:^(__unused UIAlertAction *a) {
        if (!DHOpenPackageManager()) {
            UIAlertController *error = [UIAlertController alertControllerWithTitle:@"未找到包管理器"
                message:@"请在 Sileo 或 Zebra 添加 https://ios.decrypthub.com 后搜索 IOSDecryptHub。"
                preferredStyle:UIAlertControllerStyleAlert];
            [error addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
            [self presentViewController:error animated:YES completion:nil];
        }
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end
