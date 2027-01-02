// DHAppStatusViewController.m — 单应用详情（3 段清晰结构：身份与开关主卡 → 运行进程 → 重启/停止）

#import "DHAppStatusViewController.h"
#import "DHAppEnumerator.h"
#import "DHDesignSystem.h"
#import "DHDeviceClient.h"
#import "DHManagerState.h"
#import "dh_shared.h"
#import <QuartzCore/QuartzCore.h>

@implementation DHAppStatusViewController {
    NSString *_bundle;
    NSString *_appName;
    NSDictionary *_settings;
    NSSet *_scope;
    NSString *_error;
    dispatch_queue_t _requests;
    BOOL _loading;
    BOOL _working;

    UIScrollView *_scrollView;
    UIRefreshControl *_refreshControl;
    UIStackView *_rootStack;

    // 卡片 1：应用身份 + 注入开关 + 回执
    UIView *_iconFrame;
    DHStatusPillView *_heroPill;
    DHStatusPillView *_receiptPill;
    UISwitch *_scopeSwitch;
    DHInlineNoticeView *_errorBanner;

    // 卡片 2：已登记进程
    DHStatusPillView *_procCountPill;
    UIStackView *_procListStack;

    // 卡片 3：重启 / 停止
    DHBentoCardControl *_restartCard;
    DHBentoCardControl *_stopCard;
}

- (instancetype)initWithBundleId:(NSString *)bundleId name:(nullable NSString *)name {
    if ((self = [super initWithNibName:nil bundle:nil])) {
        _bundle = [bundleId copy];
        _appName = name.length ? [name copy] : [bundleId copy];
        self.title = _appName;
        _scope = [NSSet set];
        _requests = dispatch_queue_create("com.iosdecrypthub.manager.app-status", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.navigationItem.largeTitleDisplayMode = UINavigationItemLargeTitleDisplayModeNever;
    self.view.backgroundColor = DHColorCanvas();

    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc]
        initWithImage:[UIImage systemImageNamed:@"arrow.clockwise"]
                style:UIBarButtonItemStylePlain
               target:self
               action:@selector(manualRefresh)];
    self.navigationItem.rightBarButtonItem.accessibilityLabel = @"刷新应用状态";

    [self buildCanvas];
    [self renderAll];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refresh];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection]) {
        _iconFrame.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    }
}

#pragma mark - 3 段清晰布局

- (void)buildCanvas {
    _scrollView = [[UIScrollView alloc] init];
    _scrollView.translatesAutoresizingMaskIntoConstraints = NO;
    _scrollView.alwaysBounceVertical = YES;
    _scrollView.showsVerticalScrollIndicator = NO;
    [self.view addSubview:_scrollView];

    _refreshControl = [[UIRefreshControl alloc] init];
    _refreshControl.tintColor = DHColorInkSoft();
    [_refreshControl addTarget:self action:@selector(manualRefresh) forControlEvents:UIControlEventValueChanged];
    _scrollView.refreshControl = _refreshControl;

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

    [_rootStack addArrangedSubview:[self buildMainCard]];

    _errorBanner = [[DHInlineNoticeView alloc] init];
    _errorBanner.hidden = YES;
    [_rootStack addArrangedSubview:_errorBanner];

    [_rootStack addArrangedSubview:[self buildProcessCard]];
    [_rootStack addArrangedSubview:[self buildRecoveryPair]];
}

- (UIView *)buildMainCard {
    DHPaperCardView *card = [[DHPaperCardView alloc] init];
    card.cornerRadius = 22;

    _iconFrame = [[UIView alloc] init];
    _iconFrame.translatesAutoresizingMaskIntoConstraints = NO;
    _iconFrame.backgroundColor = DHColorWash();
    _iconFrame.layer.cornerRadius = 14;
    _iconFrame.layer.cornerCurve = kCACornerCurveContinuous;
    _iconFrame.layer.borderWidth = DHHairlineWidth();
    _iconFrame.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    _iconFrame.clipsToBounds = YES;

    UIImageView *iv = [[UIImageView alloc] initWithImage:DHAppListIcon(_bundle, nil, _appName)];
    iv.translatesAutoresizingMaskIntoConstraints = NO;
    iv.contentMode = UIViewContentModeScaleAspectFill;
    [_iconFrame addSubview:iv];

    UILabel *nameLabel = [[UILabel alloc] init];
    nameLabel.text = _appName;
    nameLabel.font = DHFontCardTitle();
    nameLabel.textColor = DHColorInk();
    nameLabel.numberOfLines = 2;
    nameLabel.adjustsFontForContentSizeCategory = YES;

    UIButton *bundleBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [bundleBtn setTitle:_bundle forState:UIControlStateNormal];
    [bundleBtn setTitleColor:DHColorInkSoft() forState:UIControlStateNormal];
    bundleBtn.titleLabel.font = DHFontMonoCaption();
    bundleBtn.titleLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;
    bundleBtn.contentHorizontalAlignment = UIControlContentHorizontalAlignmentLeading;
    [bundleBtn addTarget:self action:@selector(copyBundleId) forControlEvents:UIControlEventTouchUpInside];

    _heroPill = [[DHStatusPillView alloc] init];
    UIView *pillWrap = [[UIView alloc] init];
    _heroPill.translatesAutoresizingMaskIntoConstraints = NO;
    [pillWrap addSubview:_heroPill];
    [NSLayoutConstraint activateConstraints:@[
        [_heroPill.topAnchor constraintEqualToAnchor:pillWrap.topAnchor constant:2],
        [_heroPill.bottomAnchor constraintEqualToAnchor:pillWrap.bottomAnchor],
        [_heroPill.leadingAnchor constraintEqualToAnchor:pillWrap.leadingAnchor],
        [_heroPill.trailingAnchor constraintLessThanOrEqualToAnchor:pillWrap.trailingAnchor],
    ]];

    UIStackView *meta = [[UIStackView alloc] initWithArrangedSubviews:@[nameLabel, bundleBtn, pillWrap]];
    meta.axis = UILayoutConstraintAxisVertical;
    meta.spacing = 3;

    UIStackView *top = [[UIStackView alloc] initWithArrangedSubviews:@[_iconFrame, meta]];
    top.axis = UILayoutConstraintAxisHorizontal;
    top.alignment = UIStackViewAlignmentCenter;
    top.spacing = 14;

    UIView *divider = [[UIView alloc] init];
    divider.backgroundColor = DHColorRule();
    [divider.heightAnchor constraintEqualToConstant:DHHairlineWidth()].active = YES;

    // 开关 + 配置回执一体控制行
    UILabel *scopeLabel = [[UILabel alloc] init];
    scopeLabel.text = @"允许后续注入";
    scopeLabel.font = DHFontBodyMedium();
    scopeLabel.textColor = DHColorInk();
    scopeLabel.adjustsFontForContentSizeCategory = YES;

    _receiptPill = [[DHStatusPillView alloc] init];

    _scopeSwitch = [[UISwitch alloc] init];
    _scopeSwitch.onTintColor = DHColorPositive();
    _scopeSwitch.accessibilityLabel = @"允许此应用后续注入";
    [_scopeSwitch addTarget:self action:@selector(changeScope:) forControlEvents:UIControlEventValueChanged];

    UIStackView *ctrlRow = [[UIStackView alloc] initWithArrangedSubviews:@[scopeLabel, _receiptPill, [UIView new], _scopeSwitch]];
    ctrlRow.axis = UILayoutConstraintAxisHorizontal;
    ctrlRow.alignment = UIStackViewAlignmentCenter;
    ctrlRow.spacing = 8;

    UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[top, divider, ctrlRow]];
    v.axis = UILayoutConstraintAxisVertical;
    v.spacing = 16;
    v.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:v];

    [NSLayoutConstraint activateConstraints:@[
        [_iconFrame.widthAnchor constraintEqualToConstant:60],
        [_iconFrame.heightAnchor constraintEqualToConstant:60],
        [iv.topAnchor constraintEqualToAnchor:_iconFrame.topAnchor],
        [iv.bottomAnchor constraintEqualToAnchor:_iconFrame.bottomAnchor],
        [iv.leadingAnchor constraintEqualToAnchor:_iconFrame.leadingAnchor],
        [iv.trailingAnchor constraintEqualToAnchor:_iconFrame.trailingAnchor],

        [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:18],
        [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
        [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
    ]];
    return card;
}

- (UIView *)buildProcessCard {
    DHPaperCardView *card = [[DHPaperCardView alloc] init];
    card.cornerRadius = 20;

    UILabel *title = [[UILabel alloc] init];
    title.text = @"已登记引擎";
    title.font = DHFontBodySemibold();
    title.textColor = DHColorInk();
    title.adjustsFontForContentSizeCategory = YES;

    _procCountPill = [[DHStatusPillView alloc] init];

    UIStackView *header = [[UIStackView alloc] initWithArrangedSubviews:@[title, _procCountPill, [UIView new]]];
    header.axis = UILayoutConstraintAxisHorizontal;
    header.alignment = UIStackViewAlignmentCenter;
    header.spacing = 8;

    _procListStack = [[UIStackView alloc] init];
    _procListStack.axis = UILayoutConstraintAxisVertical;
    _procListStack.spacing = 10;

    UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[header, _procListStack]];
    v.axis = UILayoutConstraintAxisVertical;
    v.spacing = 12;
    v.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:v];

    [NSLayoutConstraint activateConstraints:@[
        [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
        [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
        [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
    ]];
    return card;
}

- (UIView *)buildRecoveryPair {
    _restartCard = [[DHBentoCardControl alloc] init];
    _restartCard.cornerRadius = 18;
    [_restartCard applyTintedTone:DHStatusToneInfo tinted:YES];
    [_restartCard addTarget:self action:@selector(confirmRestart) forControlEvents:UIControlEventTouchUpInside];

    UIImageView *rIcon = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"arrow.clockwise"]];
    rIcon.tintColor = DHColorBlue();
    rIcon.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:17 weight:UIImageSymbolWeightSemibold];
    UILabel *rLabel = [[UILabel alloc] init];
    rLabel.text = @"重启应用";
    rLabel.font = DHFontBodySemibold();
    rLabel.textColor = DHColorBlue();
    rLabel.adjustsFontForContentSizeCategory = YES;
    UIStackView *rStack = [[UIStackView alloc] initWithArrangedSubviews:@[rIcon, rLabel]];
    rStack.axis = UILayoutConstraintAxisHorizontal;
    rStack.alignment = UIStackViewAlignmentCenter;
    rStack.spacing = 8;
    rStack.userInteractionEnabled = NO;
    rStack.translatesAutoresizingMaskIntoConstraints = NO;
    [_restartCard addSubview:rStack];

    _stopCard = [[DHBentoCardControl alloc] init];
    _stopCard.cornerRadius = 18;
    [_stopCard applyTintedTone:DHStatusToneDanger tinted:YES];
    [_stopCard addTarget:self action:@selector(confirmStop) forControlEvents:UIControlEventTouchUpInside];

    UIImageView *sIcon = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"stop.circle.fill"]];
    sIcon.tintColor = DHColorDanger();
    sIcon.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:17 weight:UIImageSymbolWeightSemibold];
    UILabel *sLabel = [[UILabel alloc] init];
    sLabel.text = @"停止应用";
    sLabel.font = DHFontBodySemibold();
    sLabel.textColor = DHColorDanger();
    sLabel.adjustsFontForContentSizeCategory = YES;
    UIStackView *sStack = [[UIStackView alloc] initWithArrangedSubviews:@[sIcon, sLabel]];
    sStack.axis = UILayoutConstraintAxisHorizontal;
    sStack.alignment = UIStackViewAlignmentCenter;
    sStack.spacing = 8;
    sStack.userInteractionEnabled = NO;
    sStack.translatesAutoresizingMaskIntoConstraints = NO;
    [_stopCard addSubview:sStack];

    [NSLayoutConstraint activateConstraints:@[
        [_restartCard.heightAnchor constraintEqualToConstant:58],
        [rStack.centerXAnchor constraintEqualToAnchor:_restartCard.centerXAnchor],
        [rStack.centerYAnchor constraintEqualToAnchor:_restartCard.centerYAnchor],

        [_stopCard.heightAnchor constraintEqualToConstant:58],
        [sStack.centerXAnchor constraintEqualToAnchor:_stopCard.centerXAnchor],
        [sStack.centerYAnchor constraintEqualToAnchor:_stopCard.centerYAnchor],
    ]];

    UIStackView *pair = [[UIStackView alloc] initWithArrangedSubviews:@[_restartCard, _stopCard]];
    pair.axis = UILayoutConstraintAxisHorizontal;
    pair.distribution = UIStackViewDistributionFillEqually;
    pair.spacing = 12;
    return pair;
}

#pragma mark - 渲染

- (void)renderAll {
    BOOL protectedCore = DHIsProtectedCoreBundle(_bundle);
    BOOL allowed = [_scope containsObject:_bundle];
    NSArray *processes = [_settings[@"processes"] isKindOfClass:NSArray.class] ? _settings[@"processes"] : @[];

    if (protectedCore) {
        [_heroPill configureWithText:@"核心进程保护" symbol:@"lock.fill" tone:DHStatusToneWarning];
    } else if (_error.length) {
        [_heroPill configureWithText:@"未确认" tone:DHStatusToneWarning showDot:YES];
    } else if (!_settings) {
        [_heroPill configureWithText:@"同步中" tone:DHStatusToneNeutral showDot:YES];
    } else if (processes.count > 0) {
        [_heroPill configureWithText:(allowed ? @"引擎已登记" : @"已关注入 · 仍驻留")
                                tone:(allowed ? DHStatusTonePositive : DHStatusToneWarning)
                             showDot:YES];
    } else if (allowed) {
        [_heroPill configureWithText:@"待启动生效" tone:DHStatusToneAqua showDot:YES];
    } else {
        [_heroPill configureWithText:@"未启用" tone:DHStatusToneNeutral showDot:YES];
    }

    if (_error.length) {
        _errorBanner.hidden = NO;
        [_errorBanner configureWithMessage:_error tone:DHStatusToneWarning actionTitle:@"重试" target:self action:@selector(manualRefresh)];
    } else {
        _errorBanner.hidden = YES;
    }

    BOOL canAct = (!protectedCore && _settings && !_error && !_working && !_loading);
    _scopeSwitch.on = allowed;
    _scopeSwitch.enabled = canAct;

    NSString *status = [_settings[@"status"] isKindOfClass:NSString.class] ? _settings[@"status"] : @"";
    if (protectedCore) {
        [_receiptPill configureWithText:@"已锁定" symbol:@"lock.fill" tone:DHStatusToneNeutral];
    } else if (_error.length) {
        [_receiptPill configureWithText:@"未确认" tone:DHStatusToneDanger showDot:YES];
    } else if ([status isEqual:@"applied"]) {
        [_receiptPill configureWithText:@"已应用" tone:DHStatusTonePositive showDot:YES];
    } else if ([status isEqual:@"pending"]) {
        [_receiptPill configureWithText:@"待确认" tone:DHStatusToneWarning showDot:YES];
    } else if ([status isEqual:@"offline"]) {
        [_receiptPill configureWithText:@"无引擎" tone:DHStatusToneNeutral showDot:NO];
    } else if ([status isEqual:@"saved"]) {
        [_receiptPill configureWithText:@"已保存" tone:DHStatusToneInfo showDot:YES];
    } else {
        [_receiptPill configureWithText:@"…" tone:DHStatusToneNeutral showDot:NO];
    }

    [_procCountPill configureWithText:[NSString stringWithFormat:@"%lu", (unsigned long)processes.count]
                                 tone:(processes.count > 0 ? DHStatusTonePositive : DHStatusToneNeutral)
                              showDot:(processes.count > 0)];
    for (UIView *sub in _procListStack.arrangedSubviews) {
        [_procListStack removeArrangedSubview:sub];
        [sub removeFromSuperview];
    }
    if (!processes.count) {
        UIView *emptyBox = [[UIView alloc] init];
        emptyBox.backgroundColor = DHColorWash();
        emptyBox.layer.cornerRadius = 14;
        emptyBox.layer.cornerCurve = kCACornerCurveContinuous;

        UIImageView *cpuIcon = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"cpu"]];
        cpuIcon.tintColor = DHColorInkMuted();
        cpuIcon.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:15 weight:UIImageSymbolWeightMedium];

        UILabel *eLabel = [[UILabel alloc] init];
        eLabel.text = @"暂无登记引擎 · 不等同于未运行";
        eLabel.font = DHFontCaption();
        eLabel.textColor = DHColorInkSoft();
        eLabel.adjustsFontForContentSizeCategory = YES;

        UIStackView *es = [[UIStackView alloc] initWithArrangedSubviews:@[cpuIcon, eLabel]];
        es.axis = UILayoutConstraintAxisHorizontal;
        es.alignment = UIStackViewAlignmentCenter;
        es.spacing = 8;
        es.translatesAutoresizingMaskIntoConstraints = NO;
        [emptyBox addSubview:es];
        [NSLayoutConstraint activateConstraints:@[
            [es.topAnchor constraintEqualToAnchor:emptyBox.topAnchor constant:14],
            [es.bottomAnchor constraintEqualToAnchor:emptyBox.bottomAnchor constant:-14],
            [es.centerXAnchor constraintEqualToAnchor:emptyBox.centerXAnchor],
        ]];
        [_procListStack addArrangedSubview:emptyBox];

        NSDictionary *diag = [_settings[@"diagnosis"] isKindOfClass:NSDictionary.class] ? _settings[@"diagnosis"] : nil;
        NSString *diagHint = [diag[@"hintZh"] isKindOfClass:NSString.class] && [diag[@"hintZh"] length]
            ? diag[@"hintZh"]
            : ([diag[@"hint"] isKindOfClass:NSString.class] ? diag[@"hint"] : nil);
        if (diag && [diag[@"osRunning"] boolValue] && diagHint.length) {
            DHInlineNoticeView *notice = [[DHInlineNoticeView alloc] init];
            DHStatusTone tone = [diag[@"likelyNotIdhBug"] boolValue] ? DHStatusToneWarning : DHStatusToneInfo;
            [notice configureWithMessage:diagHint tone:tone actionTitle:nil target:nil action:nil];
            [_procListStack addArrangedSubview:notice];
        }
    } else {
        for (NSUInteger i = 0; i < processes.count; i++) {
            NSDictionary *p = processes[i];
            DHBentoCardControl *pCard = [[DHBentoCardControl alloc] init];
            pCard.cornerRadius = 14;
            pCard.backgroundColor = DHColorWash();
            pCard.tag = (NSInteger)i;
            [pCard addTarget:self action:@selector(copyProcessGeneration:) forControlEvents:UIControlEventTouchUpInside];

            UILabel *pidLabel = [[UILabel alloc] init];
            pidLabel.text = [NSString stringWithFormat:@"PID %@", p[@"pid"] ?: @"?"];
            pidLabel.font = DHFontMonoBody();
            pidLabel.textColor = DHColorInk();

            UILabel *buildLabel = [[UILabel alloc] init];
            buildLabel.text = [p[@"agentBuild"] isKindOfClass:NSString.class] ? p[@"agentBuild"] : @"";
            buildLabel.font = DHFontMonoCaption();
            buildLabel.textColor = DHColorInkSoft();

            DHStatusPillView *appliedPill = [[DHStatusPillView alloc] init];
            BOOL applied = [p[@"applied"] boolValue];
            [appliedPill configureWithText:(applied ? @"已确认" : @"待确认")
                                      tone:(applied ? DHStatusTonePositive : DHStatusToneWarning)
                                   showDot:YES];

            UIStackView *top = [[UIStackView alloc] initWithArrangedSubviews:@[pidLabel, buildLabel, [UIView new], appliedPill]];
            top.axis = UILayoutConstraintAxisHorizontal;
            top.alignment = UIStackViewAlignmentCenter;
            top.spacing = 8;

            UILabel *genLabel = [[UILabel alloc] init];
            genLabel.text = [p[@"processGeneration"] isKindOfClass:NSString.class] ? p[@"processGeneration"] : @"";
            genLabel.font = DHFontMonoCaption();
            genLabel.textColor = DHColorInkMuted();
            genLabel.lineBreakMode = NSLineBreakByTruncatingMiddle;

            UIStackView *pv = [[UIStackView alloc] initWithArrangedSubviews:@[top, genLabel]];
            pv.axis = UILayoutConstraintAxisVertical;
            pv.spacing = 5;
            pv.userInteractionEnabled = NO;
            pv.translatesAutoresizingMaskIntoConstraints = NO;
            [pCard addSubview:pv];
            [NSLayoutConstraint activateConstraints:@[
                [pv.topAnchor constraintEqualToAnchor:pCard.topAnchor constant:12],
                [pv.bottomAnchor constraintEqualToAnchor:pCard.bottomAnchor constant:-12],
                [pv.leadingAnchor constraintEqualToAnchor:pCard.leadingAnchor constant:14],
                [pv.trailingAnchor constraintEqualToAnchor:pCard.trailingAnchor constant:-14],
            ]];
            [_procListStack addArrangedSubview:pCard];
        }
    }

    _restartCard.enabled = canAct;
    _restartCard.alpha = canAct ? 1.0 : 0.42;
    _stopCard.enabled = canAct;
    _stopCard.alpha = canAct ? 1.0 : 0.42;
}

#pragma mark - 操作

- (void)copyBundleId {
    UIPasteboard.generalPasteboard.string = _bundle;
    DHHapticSuccess();
    DHShowToast(self, @"已复制 Bundle ID", DHStatusTonePositive);
}

- (void)copyProcessGeneration:(UIControl *)sender {
    NSArray *processes = _settings[@"processes"];
    if (sender.tag < 0 || sender.tag >= (NSInteger)processes.count) return;
    NSString *gen = processes[sender.tag][@"processGeneration"];
    if ([gen isKindOfClass:NSString.class] && gen.length) {
        UIPasteboard.generalPasteboard.string = gen;
        DHHapticSuccess();
        DHShowToast(self, @"已复制进程代际", DHStatusTonePositive);
    }
}

- (void)manualRefresh {
    DHHapticLight();
    [self refresh];
}

- (void)refresh {
    if (_loading || _working) return;
    _loading = YES;
    dispatch_async(_requests, ^{
        NSDictionary *scopeReply = DHDeviceRequest(@"get_injection_scope", @{});
        NSDictionary *settingsReply = DHDeviceRequest(@"get_app_settings", @{@"bundleId": self->_bundle});
        NSDictionary *scope = DHDeviceResponseData(scopeReply);
        NSDictionary *settings = DHDeviceResponseData(settingsReply);
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_loading = NO;
            [self->_refreshControl endRefreshing];
            if ([scope[@"scope"] isKindOfClass:NSArray.class] &&
                [settings[@"bundleId"] isEqual:self->_bundle] &&
                [settings[@"processes"] isKindOfClass:NSArray.class]) {
                self->_scope = [NSSet setWithArray:scope[@"scope"]];
                self->_settings = settings;
                self->_error = nil;
            } else {
                self->_error = !scope ? DHDeviceErrorText(scopeReply)
                    : (!settings ? DHDeviceErrorText(settingsReply) : @"设备返回了不匹配的应用状态");
            }
            [self renderAll];
        });
    });
}

- (void)changeScope:(UISwitch *)sender {
    BOOL enabled = sender.on;
    DHHapticLight();
    sender.enabled = NO;
    _working = YES;
    [self renderAll];
    dispatch_async(_requests, ^{
        NSDictionary *reply = DHDeviceRequest(@"set_injection_scope", @{
            @"add": enabled ? @[self->_bundle] : @[],
            @"remove": enabled ? @[] : @[self->_bundle],
        });
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_working = NO;
            if (!DHDeviceResponseData(reply)) {
                DHHapticWarning();
                [self showError:DHDeviceErrorText(reply)];
            } else {
                DHHapticSuccess();
            }
            [self refresh];
        });
    });
}

- (void)showError:(NSString *)message {
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"操作未完成"
                                                                   message:message
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:alert animated:YES completion:nil];
}

- (void)confirmRestart { [self presentControlConfirmStop:NO]; }
- (void)confirmStop    { [self presentControlConfirmStop:YES]; }

- (void)presentControlConfirmStop:(BOOL)stop {
    if (DHIsProtectedCoreBundle(_bundle) || !_settings || _error || _working || _loading) return;
    DHHapticWarning();
    UIAlertController *alert = [UIAlertController alertControllerWithTitle:(stop ? @"停止此应用？" : @"重新启动此应用？")
                                                                   message:(stop ? @"会结束应用和进程内任务，不会删除配置或历史记录。" : @"会结束并重新打开应用，按当前注入许可加载。")
                                                            preferredStyle:UIAlertControllerStyleAlert];
    [alert addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    NSArray *generations = DHManagerProcessGenerations(_settings[@"processes"]);
    [alert addAction:[UIAlertAction actionWithTitle:(stop ? @"停止应用" : @"重新启动")
                                              style:UIAlertActionStyleDestructive
                                            handler:^(__unused UIAlertAction *action) {
        self->_working = YES;
        [self renderAll];
        dispatch_async(self->_requests, ^{
            NSDictionary *reply = DHDeviceRequest(stop ? @"stop_app" : @"relaunch_app", @{
                @"bundleId": self->_bundle,
                @"processGenerations": generations,
            });
            dispatch_async(dispatch_get_main_queue(), ^{
                self->_working = NO;
                if (!DHDeviceResponseData(reply)) {
                    DHHapticWarning();
                    [self showError:DHDeviceErrorText(reply)];
                } else {
                    DHHapticSuccess();
                    DHShowToast(self, stop ? @"已提交停止指令" : @"已提交重启指令", DHStatusTonePositive);
                }
                [self refresh];
            });
        });
    }]];
    [self presentViewController:alert animated:YES completion:nil];
}

@end
