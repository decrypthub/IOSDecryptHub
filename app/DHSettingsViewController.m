// DHSettingsViewController.m — 设置与社群（维护工具三联卡：历史版本 / 越狱源 / 状态诊断 + 公众号 + 社群）

#import "DHSettingsViewController.h"
#import "DHConfigStore.h"
#import "DHDesignSystem.h"
#import "DHVersionsViewController.h"
#import "dh_shared.h"
#import "../src/session/idh_session_ipc.h"
#import <QuartzCore/QuartzCore.h>

static NSString *const kDHWeChatAccount = @"DecryptHub";

static CGFloat dh_follow_aspect(void) {
    static CGFloat aspect = 0;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSString *path = [[NSBundle mainBundle] pathForResource:@"wechat-follow" ofType:@"png"];
        UIImage *image = path.length ? [UIImage imageWithContentsOfFile:path] : nil;
        aspect = (image.size.width > 0) ? image.size.height / image.size.width : 0.308;
    });
    return aspect;
}

@interface DHSettingsViewController () <UIDocumentPickerDelegate>
@property (nonatomic, copy) NSDictionary *updaterState;
@property (nonatomic, copy, nullable) NSString *latestVersion;
@property (nonatomic, assign) BOOL hasUpdateRow;
@end

@implementation DHSettingsViewController {
    UIScrollView *_scrollView;
    UIStackView *_rootStack;

    UIView *_qrContainer;
    DHPaperCardView *_updateBannerCard;
    UILabel *_updateBannerVer;
    DHInlineNoticeView *_errorNotice;

    dispatch_queue_t _diagQueue;
    NSURL *_diagnosticURL;
    UIDocumentPickerViewController *_diagnosticPicker;
    BOOL _exportingDiag;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"设置";
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
    self.view.backgroundColor = DHColorCanvas();
    _diagQueue = dispatch_queue_create("com.iosdecrypthub.manager.settings.diag", DISPATCH_QUEUE_SERIAL);

    [self buildCanvas];

    CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(),
        (__bridge const void *)self, dh_settings_state_changed,
        (__bridge CFStringRef)DH_NOTIFY_STATE, NULL,
        CFNotificationSuspensionBehaviorDeliverImmediately);
}

static void dh_settings_state_changed(__unused CFNotificationCenterRef center,
    __unused void *observer, __unused CFStringRef name,
    __unused const void *object, __unused CFDictionaryRef info) {
    DHSettingsViewController *vc = (__bridge DHSettingsViewController *)observer;
    dispatch_async(dispatch_get_main_queue(), ^{ [vc reload]; });
}

- (void)dealloc {
    CFNotificationCenterRemoveObserver(CFNotificationCenterGetDarwinNotifyCenter(),
        (__bridge const void *)self, (__bridge CFStringRef)DH_NOTIFY_STATE, NULL);
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self reload];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection]) {
        _qrContainer.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    }
}

#pragma mark - 精简画布

- (void)buildCanvas {
    _scrollView = [[UIScrollView alloc] init];
    _scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    _scrollView.alwaysBounceVertical = YES;
    _scrollView.showsVerticalScrollIndicator = NO;
    [self.view addSubview:_scrollView];

    _rootStack = [[UIStackView alloc] init];
    _rootStack.axis = UILayoutConstraintAxisVertical;
    _rootStack.spacing = 16;
    _rootStack.translatesAutoresizingMaskIntoConstraints = NO;
    [_scrollView addSubview:_rootStack];

    [NSLayoutConstraint activateConstraints:@[
        [_scrollView.topAnchor constraintEqualToAnchor:self.view.topAnchor],
        [_scrollView.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [_scrollView.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [_scrollView.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],

        [_rootStack.topAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.topAnchor constant:12],
        [_rootStack.bottomAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.bottomAnchor constant:-28],
        [_rootStack.leadingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.leadingAnchor constant:16],
        [_rootStack.trailingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.trailingAnchor constant:-16],
    ]];

    [_rootStack addArrangedSubview:[self buildUpdateBannerCard]];

    _errorNotice = [[DHInlineNoticeView alloc] init];
    _errorNotice.hidden = YES;
    [_rootStack addArrangedSubview:_errorNotice];

    [_rootStack addArrangedSubview:[self buildMaintenanceTrio]];
    [_rootStack addArrangedSubview:[self buildWeChatCard]];
    [_rootStack addArrangedSubview:[self buildSocialPair]];
    [_rootStack addArrangedSubview:[self buildVersionFooter]];
}

- (UIView *)buildUpdateBannerCard {
    _updateBannerCard = [[DHPaperCardView alloc] init];
    _updateBannerCard.cornerRadius = 20;
    _updateBannerCard.hidden = YES;

    DHIconBadgeView *icon = [[DHIconBadgeView alloc] initWithSymbol:@"arrow.down.circle.fill" tone:DHStatusTonePositive size:40];

    UILabel *title = [[UILabel alloc] init];
    title.text = @"发现新版本";
    title.font = DHFontBodySemibold();
    title.textColor = DHColorInk();

    _updateBannerVer = [[UILabel alloc] init];
    _updateBannerVer.font = DHFontMonoCaption();
    _updateBannerVer.textColor = DHColorPositive();

    UIStackView *ts = [[UIStackView alloc] initWithArrangedSubviews:@[title, _updateBannerVer]];
    ts.axis = UILayoutConstraintAxisVertical;
    ts.spacing = 2;

    DHActionPillButton *btn = [[DHActionPillButton alloc] init];
    [btn configureWithTitle:@"更新" symbol:@"arrow.up.right" tone:DHStatusTonePositive solid:YES];
    [btn addTarget:self action:@selector(installUpdate) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[icon, ts, btn]];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.alignment = UIStackViewAlignmentCenter;
    row.spacing = 12;
    row.translatesAutoresizingMaskIntoConstraints = NO;
    [_updateBannerCard addSubview:row];

    [NSLayoutConstraint activateConstraints:@[
        [row.topAnchor constraintEqualToAnchor:_updateBannerCard.topAnchor constant:14],
        [row.bottomAnchor constraintEqualToAnchor:_updateBannerCard.bottomAnchor constant:-14],
        [row.leadingAnchor constraintEqualToAnchor:_updateBannerCard.leadingAnchor constant:16],
        [row.trailingAnchor constraintEqualToAnchor:_updateBannerCard.trailingAnchor constant:-16],
    ]];
    return _updateBannerCard;
}

- (DHBentoCardControl *)makeSquareTileWithSymbol:(NSString *)symbol tone:(DHStatusTone)tone title:(NSString *)title action:(SEL)action {
    DHBentoCardControl *tile = [[DHBentoCardControl alloc] init];
    tile.cornerRadius = 18;
    [tile addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];

    DHIconBadgeView *icon = [[DHIconBadgeView alloc] initWithSymbol:symbol tone:tone size:38];

    UILabel *label = [[UILabel alloc] init];
    label.text = title;
    label.font = DHFontCaptionMedium();
    label.textColor = DHColorInk();
    label.textAlignment = NSTextAlignmentCenter;
    label.adjustsFontForContentSizeCategory = YES;

    UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[icon, label]];
    v.axis = UILayoutConstraintAxisVertical;
    v.alignment = UIStackViewAlignmentCenter;
    v.spacing = 10;
    v.userInteractionEnabled = NO;
    v.translatesAutoresizingMaskIntoConstraints = NO;
    [tile addSubview:v];

    [NSLayoutConstraint activateConstraints:@[
        [tile.heightAnchor constraintGreaterThanOrEqualToConstant:100],
        [v.centerXAnchor constraintEqualToAnchor:tile.centerXAnchor],
        [v.centerYAnchor constraintEqualToAnchor:tile.centerYAnchor],
        [v.leadingAnchor constraintGreaterThanOrEqualToAnchor:tile.leadingAnchor constant:8],
        [v.trailingAnchor constraintLessThanOrEqualToAnchor:tile.trailingAnchor constant:-8],
    ]];
    return tile;
}

- (UIView *)buildMaintenanceTrio {
    DHBentoCardControl *hist = [self makeSquareTileWithSymbol:@"clock.arrow.circlepath" tone:DHStatusToneNeutral title:@"历史版本" action:@selector(openHistory)];
    DHBentoCardControl *repo = [self makeSquareTileWithSymbol:@"shippingbox" tone:DHStatusToneAqua title:@"添加越狱源" action:@selector(addRepoSource)];
    DHBentoCardControl *diag = [self makeSquareTileWithSymbol:@"doc.text.magnifyingglass" tone:DHStatusToneInfo title:@"导出诊断" action:@selector(exportDiagnostics)];

    UIStackView *trio = [[UIStackView alloc] initWithArrangedSubviews:@[hist, repo, diag]];
    trio.axis = UILayoutConstraintAxisHorizontal;
    trio.distribution = UIStackViewDistributionFillEqually;
    trio.spacing = 10;
    return trio;
}

- (DHBentoCardControl *)makeSocialTileWithSymbol:(NSString *)symbol tone:(DHStatusTone)tone title:(NSString *)title sub:(NSString *)sub action:(SEL)action {
    DHBentoCardControl *tile = [[DHBentoCardControl alloc] init];
    tile.cornerRadius = 18;
    [tile addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];

    DHIconBadgeView *icon = [[DHIconBadgeView alloc] initWithSymbol:symbol tone:tone size:36];
    UIImageView *arrow = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"arrow.up.right"]];
    arrow.tintColor = DHColorInkMuted();
    arrow.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:12 weight:UIImageSymbolWeightSemibold];

    UIStackView *top = [[UIStackView alloc] initWithArrangedSubviews:@[icon, [UIView new], arrow]];
    top.axis = UILayoutConstraintAxisHorizontal;
    top.alignment = UIStackViewAlignmentTop;

    UILabel *tLabel = [[UILabel alloc] init];
    tLabel.text = title;
    tLabel.font = DHFontBodySemibold();
    tLabel.textColor = DHColorInk();
    tLabel.adjustsFontForContentSizeCategory = YES;

    UILabel *sLabel = [[UILabel alloc] init];
    sLabel.text = sub;
    sLabel.font = DHFontMonoCaption();
    sLabel.textColor = DHColorInkSoft();
    sLabel.adjustsFontSizeToFitWidth = YES;
    sLabel.minimumScaleFactor = 0.8;

    UIStackView *bot = [[UIStackView alloc] initWithArrangedSubviews:@[tLabel, sLabel]];
    bot.axis = UILayoutConstraintAxisVertical;
    bot.spacing = 2;

    UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[top, [UIView new], bot]];
    v.axis = UILayoutConstraintAxisVertical;
    v.spacing = 10;
    v.userInteractionEnabled = NO;
    v.translatesAutoresizingMaskIntoConstraints = NO;
    [tile addSubview:v];

    [NSLayoutConstraint activateConstraints:@[
        [tile.heightAnchor constraintGreaterThanOrEqualToConstant:106],
        [v.topAnchor constraintEqualToAnchor:tile.topAnchor constant:14],
        [v.bottomAnchor constraintEqualToAnchor:tile.bottomAnchor constant:-14],
        [v.leadingAnchor constraintEqualToAnchor:tile.leadingAnchor constant:14],
        [v.trailingAnchor constraintEqualToAnchor:tile.trailingAnchor constant:-14],
    ]];
    return tile;
}

- (UIView *)buildWeChatCard {
    DHBentoCardControl *card = [[DHBentoCardControl alloc] init];
    card.cornerRadius = 20;
    [card addTarget:self action:@selector(copyAccount) forControlEvents:UIControlEventTouchUpInside];

    _qrContainer = [[UIView alloc] init];
    _qrContainer.translatesAutoresizingMaskIntoConstraints = NO;
    _qrContainer.backgroundColor = UIColor.whiteColor;
    _qrContainer.layer.cornerRadius = 12;
    _qrContainer.layer.cornerCurve = kCACornerCurveContinuous;
    _qrContainer.layer.borderWidth = DHHairlineWidth();
    _qrContainer.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    _qrContainer.clipsToBounds = YES;

    UIImageView *img = [[UIImageView alloc] init];
    img.translatesAutoresizingMaskIntoConstraints = NO;
    img.contentMode = UIViewContentModeScaleAspectFit;
    NSString *path = [[NSBundle mainBundle] pathForResource:@"wechat-follow" ofType:@"png"];
    if (path.length) img.image = [UIImage imageWithContentsOfFile:path];
    [_qrContainer addSubview:img];

    UILabel *left = [[UILabel alloc] init];
    left.text = @"公众号 · DecryptHub";
    left.font = DHFontCaptionMedium();
    left.textColor = DHColorInkSoft();

    DHStatusPillView *copyChip = [[DHStatusPillView alloc] init];
    [copyChip configureWithText:@"复制" symbol:@"doc.on.doc" tone:DHStatusToneInfo];

    UIStackView *footer = [[UIStackView alloc] initWithArrangedSubviews:@[left, [UIView new], copyChip]];
    footer.axis = UILayoutConstraintAxisHorizontal;
    footer.alignment = UIStackViewAlignmentCenter;

    UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[_qrContainer, footer]];
    v.axis = UILayoutConstraintAxisVertical;
    v.spacing = 10;
    v.userInteractionEnabled = NO;
    v.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:v];

    NSLayoutConstraint *aspect = [img.heightAnchor constraintEqualToAnchor:img.widthAnchor multiplier:dh_follow_aspect()];
    aspect.priority = UILayoutPriorityDefaultHigh;

    [NSLayoutConstraint activateConstraints:@[
        [img.topAnchor constraintEqualToAnchor:_qrContainer.topAnchor constant:6],
        [img.bottomAnchor constraintEqualToAnchor:_qrContainer.bottomAnchor constant:-6],
        [img.leadingAnchor constraintEqualToAnchor:_qrContainer.leadingAnchor constant:6],
        [img.trailingAnchor constraintEqualToAnchor:_qrContainer.trailingAnchor constant:-6],
        aspect,
        [img.heightAnchor constraintLessThanOrEqualToConstant:170],

        [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:14],
        [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-14],
        [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:14],
        [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-14],
    ]];
    return card;
}

- (UIView *)buildSocialPair {
    DHBentoCardControl *tg = [self makeSocialTileWithSymbol:@"paperplane" tone:DHStatusToneInfo title:@"Telegram" sub:@"@decrypthubteam" action:@selector(openTelegram)];
    DHBentoCardControl *xCard = [self makeSocialTileWithSymbol:@"at" tone:DHStatusToneNeutral title:@"X" sub:@"@decrypthub_" action:@selector(openX)];

    UIStackView *pair = [[UIStackView alloc] initWithArrangedSubviews:@[tg, xCard]];
    pair.axis = UILayoutConstraintAxisHorizontal;
    pair.distribution = UIStackViewDistributionFillEqually;
    pair.spacing = 12;
    return pair;
}

- (UIView *)buildVersionFooter {
    NSString *version = [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"];
    NSDictionary *meta = DHReadEngineMeta();
    NSString *variant = [meta[@"variant"] isKindOfClass:NSString.class] ? [meta[@"variant"] uppercaseString] : @"JB";

    UILabel *label = [[UILabel alloc] init];
    label.text = [NSString stringWithFormat:@"IOSDecryptHub v%@ · %@", [version isKindOfClass:NSString.class] ? version : @"—", variant];
    label.font = DHFontMonoCaption();
    label.textColor = DHColorInkMuted();
    label.textAlignment = NSTextAlignmentCenter;
    return label;
}

#pragma mark - 状态与动作

- (void)reload {
    self.updaterState = DHReadUpdaterState();
    NSString *pending = self.latestVersion ?: DHPendingUpdateVersion();
    self.latestVersion = pending;
    self.hasUpdateRow = pending.length && DHCompareVersions(DHReadEngineMeta()[@"version"] ?: @"0", pending) == NSOrderedAscending;

    _updateBannerCard.hidden = !self.hasUpdateRow;
    if (self.hasUpdateRow && self.latestVersion.length) {
        _updateBannerVer.text = [NSString stringWithFormat:@"v%@", self.latestVersion];
    }

    NSDictionary *last = self.updaterState[@"lastOp"];
    NSString *result = [last isKindOfClass:[NSDictionary class]] ? last[@"result"] : nil;
    if ([result isEqualToString:@"error"]) {
        NSString *reason = [last[@"error"] isKindOfClass:NSString.class] ? last[@"error"] : @"上次更新失败，已保留原版本";
        _errorNotice.hidden = NO;
        [_errorNotice configureWithMessage:reason tone:DHStatusToneWarning actionTitle:nil target:nil action:nil];
    } else {
        _errorNotice.hidden = YES;
    }
}

- (void)openHistory {
    DHHapticLight();
    [self.navigationController pushViewController:[[DHVersionsViewController alloc] initWithStyle:UITableViewStyleInsetGrouped] animated:YES];
}

- (void)installUpdate {
    DHHapticLight();
    if (DHOpenPackageManager()) return;
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"通过包管理器更新"
        message:@"请在 Sileo 或 Zebra 添加 https://ios.decrypthub.com，搜索 IOSDecryptHub 安装完整更新。"
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)addRepoSource {
    DHHapticLight();
    if (DHOpenAddRepoSource()) return;
    [UIPasteboard generalPasteboard].string = @"https://ios.decrypthub.com/";
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"已复制官方越狱源地址"
        message:@"未检测到 Sileo 或 Zebra。已复制 https://ios.decrypthub.com/，请在你的包管理器中手动添加源。"
        preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)copyAccount {
    [UIPasteboard generalPasteboard].string = kDHWeChatAccount;
    DHHapticSuccess();
    DHShowToast(self, @"已复制公众号 DecryptHub", DHStatusTonePositive);
}

- (void)openTelegram {
    DHHapticLight();
    NSURL *url = [NSURL URLWithString:@"https://t.me/decrypthubteam"];
    if (url) [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
}

- (void)openX {
    DHHapticLight();
    NSURL *url = [NSURL URLWithString:@"https://x.com/decrypthub_"];
    if (url) [[UIApplication sharedApplication] openURL:url options:@{} completionHandler:nil];
}

#pragma mark - 状态诊断导出

- (void)showDiagnosticExportError:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"状态诊断导出未完成"
                                                                   message:message ?: @"无法完成状态诊断导出"
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)exportDiagnostics {
    if (_exportingDiag || _diagnosticURL) return;
    DHHapticLight();
    _exportingDiag = YES;
    dispatch_async(_diagQueue, ^{
        NSDictionary *status = IDHSessionRequest(@{@"action": @"registrations"});
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_exportingDiag = NO;
            if (![status[@"ok"] boolValue]) {
                [self showDiagnosticExportError:@"当前无法读取设备服务状态，请稍后重试"];
                return;
            }
            NSDictionary *report = @{
                @"deviceStatus": status,
                @"readError": @"",
                @"installedVersion": DHReadEngineMeta()[@"version"] ?: @"unknown",
            };
            if (![NSJSONSerialization isValidJSONObject:report]) {
                [self showDiagnosticExportError:@"状态快照无法编码为 JSON，请重试"];
                return;
            }
            NSError *error = nil;
            NSData *data = [NSJSONSerialization dataWithJSONObject:report options:NSJSONWritingPrettyPrinted error:&error];
            if (!data) {
                [self showDiagnosticExportError:[NSString stringWithFormat:@"无法编码状态诊断：%@", error.localizedDescription ?: @"未知错误"]];
                return;
            }
            NSString *temporary = NSTemporaryDirectory();
            if (!temporary.length || !temporary.isAbsolutePath) {
                [self showDiagnosticExportError:@"无法获取本应用的临时目录，请稍后重试"];
                return;
            }
            NSURL *url = [NSURL fileURLWithPath:[temporary stringByAppendingPathComponent:[NSString stringWithFormat:@"IDH-device-status-%@.json", NSUUID.UUID.UUIDString]]];
            if (![data writeToURL:url options:NSDataWritingAtomic error:&error]) {
                [NSFileManager.defaultManager removeItemAtURL:url error:NULL];
                [self showDiagnosticExportError:[NSString stringWithFormat:@"无法写入状态诊断文件：%@", error.localizedDescription ?: @"未知错误"]];
                return;
            }
            UIDocumentPickerViewController *picker = [[UIDocumentPickerViewController alloc] initForExportingURLs:@[url] asCopy:YES];
            picker.delegate = self;
            self->_diagnosticURL = url;
            self->_diagnosticPicker = picker;
            [self presentViewController:picker animated:YES completion:nil];
        });
    });
}

- (void)finishDiagnosticExportForPicker:(UIDocumentPickerViewController *)picker urls:(NSArray<NSURL *> *)urls cancelled:(BOOL)cancelled {
    if (picker != _diagnosticPicker) return;
    NSURL *source = _diagnosticURL;
    _diagnosticURL = nil;
    _diagnosticPicker = nil;
    NSError *error = nil;
    BOOL cleaned = !source || [NSFileManager.defaultManager removeItemAtURL:source error:&error];
    if (!cleaned && [error.domain isEqual:NSCocoaErrorDomain] && error.code == NSFileNoSuchFileError) cleaned = YES;
    if (!cleaned) {
        NSString *state = cancelled ? @"已取消导出" : (urls.count ? @"文件已导出" : @"未收到文件保存结果");
        [self showDiagnosticExportError:[NSString stringWithFormat:@"%@，但本次临时文件清理失败：%@", state, error.localizedDescription ?: @"未知错误"]];
        return;
    }
    if (!cancelled && !urls.count) {
        [self showDiagnosticExportError:@"未收到文件保存结果，请重试"];
        return;
    }
    if (!cancelled) {
        DHHapticSuccess();
        DHShowToast(self, @"状态诊断已导出", DHStatusTonePositive);
    }
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    if (controller != _diagnosticPicker) return;
    [controller dismissViewControllerAnimated:YES completion:^{
        [self finishDiagnosticExportForPicker:controller urls:urls cancelled:NO];
    }];
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    if (controller != _diagnosticPicker) return;
    [controller dismissViewControllerAnimated:YES completion:^{
        [self finishDiagnosticExportForPicker:controller urls:@[] cancelled:YES];
    }];
}

@end
