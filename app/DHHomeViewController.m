// DHHomeViewController.m — IDH Manager 首页（3 张递进大卡：状态全景 → 活跃目标 → 版本更新）

#import "DHHomeViewController.h"
#import "DHAppEnumerator.h"
#import "DHAppStatusViewController.h"
#import "DHConfigStore.h"
#import "DHDesignSystem.h"
#import "DHDeviceClient.h"
#import "DHManagerState.h"
#import "DHRootViewController.h"
#import "DHSettingsViewController.h"
#import "dh_shared.h"
#import "../src/session/idh_session_ipc.h"
#import <QuartzCore/QuartzCore.h>

static DHStatusTone dh_home_tone(BOOL allowed, BOOL running, NSDictionary *presence) {
    if (presence.count) return allowed ? DHStatusTonePositive : DHStatusToneWarning;
    if (running) return allowed ? DHStatusToneInfo : DHStatusToneNeutral;
    return allowed ? DHStatusToneAqua : DHStatusToneNeutral;
}

static NSString *dh_home_short_status(BOOL allowed, BOOL running, NSDictionary *presence) {
    if (presence.count) return allowed ? @"已登记" : @"仍驻留";
    if (running) return allowed ? @"运行中" : @"未启用";
    return allowed ? @"待启动" : @"未运行";
}

#pragma mark - 活跃目标图标卡片

@interface DHHomeAppTile : UIControl
@property (nonatomic, copy) NSString *bundleId;
@property (nonatomic, copy) NSString *appName;
- (void)configureWithName:(NSString *)name
                 bundleId:(NSString *)bundleId
                     icon:(UIImage *)icon
                   status:(NSString *)status
                     tone:(DHStatusTone)tone;
@end

@implementation DHHomeAppTile {
    UIView *_iconFrame;
    UIImageView *_iconView;
    UIView *_statusDot;
    UILabel *_nameLabel;
    UILabel *_statusLabel;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = DHColorWash();
        self.layer.cornerRadius = 16;
        self.layer.cornerCurve = kCACornerCurveContinuous;

        _iconFrame = [[UIView alloc] init];
        _iconFrame.translatesAutoresizingMaskIntoConstraints = NO;
        _iconFrame.backgroundColor = DHColorSurface();
        _iconFrame.layer.cornerRadius = 11.5;
        _iconFrame.layer.cornerCurve = kCACornerCurveContinuous;
        _iconFrame.layer.borderWidth = DHHairlineWidth();
        _iconFrame.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
        _iconFrame.clipsToBounds = YES;
        _iconFrame.userInteractionEnabled = NO;

        _iconView = [[UIImageView alloc] init];
        _iconView.translatesAutoresizingMaskIntoConstraints = NO;
        _iconView.contentMode = UIViewContentModeScaleAspectFill;
        [_iconFrame addSubview:_iconView];

        _statusDot = [[UIView alloc] init];
        _statusDot.translatesAutoresizingMaskIntoConstraints = NO;
        _statusDot.layer.cornerRadius = 5;
        _statusDot.layer.borderWidth = 1.5;
        _statusDot.layer.borderColor = [DHColorWash() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
        _statusDot.userInteractionEnabled = NO;

        _nameLabel = [[UILabel alloc] init];
        _nameLabel.font = DHFontCaptionMedium();
        _nameLabel.textColor = DHColorInk();
        _nameLabel.textAlignment = NSTextAlignmentCenter;
        _nameLabel.numberOfLines = 1;
        _nameLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        _nameLabel.adjustsFontForContentSizeCategory = YES;

        _statusLabel = [[UILabel alloc] init];
        _statusLabel.font = [[UIFontMetrics metricsForTextStyle:UIFontTextStyleCaption2]
            scaledFontForFont:[UIFont systemFontOfSize:10.5 weight:UIFontWeightMedium]];
        _statusLabel.textAlignment = NSTextAlignmentCenter;
        _statusLabel.numberOfLines = 1;
        _statusLabel.adjustsFontForContentSizeCategory = YES;

        UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[_iconFrame, _nameLabel, _statusLabel]];
        stack.axis = UILayoutConstraintAxisVertical;
        stack.alignment = UIStackViewAlignmentCenter;
        stack.spacing = 5;
        stack.userInteractionEnabled = NO;
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        [self addSubview:stack];
        [self addSubview:_statusDot];

        [NSLayoutConstraint activateConstraints:@[
            [self.widthAnchor constraintEqualToConstant:92],
            [_iconFrame.widthAnchor constraintEqualToConstant:48],
            [_iconFrame.heightAnchor constraintEqualToConstant:48],
            [_iconView.topAnchor constraintEqualToAnchor:_iconFrame.topAnchor],
            [_iconView.bottomAnchor constraintEqualToAnchor:_iconFrame.bottomAnchor],
            [_iconView.leadingAnchor constraintEqualToAnchor:_iconFrame.leadingAnchor],
            [_iconView.trailingAnchor constraintEqualToAnchor:_iconFrame.trailingAnchor],

            [_statusDot.widthAnchor constraintEqualToConstant:10],
            [_statusDot.heightAnchor constraintEqualToConstant:10],
            [_statusDot.trailingAnchor constraintEqualToAnchor:_iconFrame.trailingAnchor constant:2],
            [_statusDot.bottomAnchor constraintEqualToAnchor:_iconFrame.bottomAnchor constant:2],

            [_nameLabel.widthAnchor constraintLessThanOrEqualToConstant:80],
            [stack.topAnchor constraintEqualToAnchor:self.topAnchor constant:12],
            [stack.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-10],
            [stack.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:6],
            [stack.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-6],
        ]];
    }
    return self;
}

- (void)configureWithName:(NSString *)name
                 bundleId:(NSString *)bundleId
                     icon:(UIImage *)icon
                   status:(NSString *)status
                     tone:(DHStatusTone)tone {
    self.bundleId = bundleId;
    self.appName = name.length ? name : bundleId;
    _iconView.image = icon;
    _nameLabel.text = self.appName;
    _statusLabel.text = status;
    _statusLabel.textColor = DHColorForTone(tone);
    _statusDot.backgroundColor = DHColorForTone(tone);
}

- (void)setHighlighted:(BOOL)highlighted {
    [super setHighlighted:highlighted];
    [UIView animateWithDuration:0.14 animations:^{
        self.transform = highlighted ? CGAffineTransformMakeScale(0.95, 0.95) : CGAffineTransformIdentity;
        self.alpha = highlighted ? 0.85 : 1.0;
    }];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection]) {
        _iconFrame.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
        _statusDot.layer.borderColor = [DHColorWash() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    }
}

@end

#pragma mark - 首页控制器

@interface DHHomeViewController ()
- (void)refreshUpdateState;
@end

static void dh_home_updater_state_changed(__unused CFNotificationCenterRef center,
    __unused void *observer, __unused CFStringRef name,
    __unused const void *object, __unused CFDictionaryRef info) {
    DHHomeViewController *vc = (__bridge DHHomeViewController *)observer;
    dispatch_async(dispatch_get_main_queue(), ^{ [vc refreshUpdateState]; });
}

@implementation DHHomeViewController {
    UIScrollView *_scrollView;
    UIRefreshControl *_refreshControl;
    UIStackView *_rootStack;

    UIView *_settingsBadge;

    // 卡片 1：状态全景主卡
    UIView *_logoFrame;
    DHStatusPillView *_servicePill;
    DHStatTileView *_engineTile;
    DHStatTileView *_enabledTile;

    DHInlineNoticeView *_errorBanner;

    // 卡片 2：活跃目标
    DHStatusPillView *_activeCountPill;
    UIScrollView *_activeScroll;
    UIStackView *_activeTilesStack;
    DHBentoCardControl *_emptyActiveButton;

    // 卡片 3：版本与更新
    DHIconBadgeView *_updateIcon;
    UILabel *_updateTitleLabel;
    UILabel *_updateSubLabel;
    DHActionPillButton *_updateBtn;

    // 数据
    NSArray<NSDictionary *> *_apps;
    NSSet<NSString *> *_scope;
    NSDictionary *_agents;
    NSDictionary *_sessionStatus;
    NSArray<NSDictionary *> *_activeApps;
    NSUInteger _enabledCount;
    NSString *_error;
    BOOL _loading;
    BOOL _loaded;
    NSTimer *_timer;
    dispatch_queue_t _requests;

    // 更新状态
    NSString *_latestVersion;
    BOOL _hasUpdate;
    BOOL _checkingUpdate;
    BOOL _checkedUpToDate;
}

- (instancetype)init {
    if ((self = [super initWithNibName:nil bundle:nil])) {
        self.title = @"首页";
        _apps = @[];
        _scope = [NSSet set];
        _agents = @{};
        _activeApps = @[];
        _requests = dispatch_queue_create("com.iosdecrypthub.manager.home", DISPATCH_QUEUE_SERIAL);
    }
    return self;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = DHColorCanvas();

    [self buildNavigationItems];
    [self buildCanvas];

    CFNotificationCenterAddObserver(CFNotificationCenterGetDarwinNotifyCenter(),
        (__bridge const void *)self, dh_home_updater_state_changed,
        (__bridge CFStringRef)DH_NOTIFY_STATE, NULL,
        CFNotificationSuspensionBehaviorDeliverImmediately);
    [self refreshUpdateState];
    [self renderAll];
}

- (void)dealloc {
    CFNotificationCenterRemoveObserver(CFNotificationCenterGetDarwinNotifyCenter(),
        (__bridge const void *)self, (__bridge CFStringRef)DH_NOTIFY_STATE, NULL);
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self refreshUpdateState];
    [self refresh];
    __weak typeof(self) weakSelf = self;
    _timer = [NSTimer scheduledTimerWithTimeInterval:4 repeats:YES block:^(__unused NSTimer *t) {
        [weakSelf refresh];
    }];
}

- (void)viewDidDisappear:(BOOL)animated {
    [super viewDidDisappear:animated];
    [_timer invalidate];
    _timer = nil;
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection]) {
        _logoFrame.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    }
}

#pragma mark - 3 张主卡片画布

- (void)buildNavigationItems {
    UIButton *settingsBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    UIImageSymbolConfiguration *symCfg = [UIImageSymbolConfiguration configurationWithPointSize:16 weight:UIImageSymbolWeightMedium];
    [settingsBtn setImage:[UIImage systemImageNamed:@"gearshape" withConfiguration:symCfg] forState:UIControlStateNormal];
    settingsBtn.tintColor = DHColorInk();
    settingsBtn.backgroundColor = DHColorWash();
    settingsBtn.layer.cornerRadius = 17;
    settingsBtn.frame = CGRectMake(0, 0, 34, 34);
    settingsBtn.accessibilityLabel = @"设置";
    [settingsBtn addTarget:self action:@selector(openSettings) forControlEvents:UIControlEventTouchUpInside];

    _settingsBadge = [[UIView alloc] initWithFrame:CGRectMake(24, 4, 8, 8)];
    _settingsBadge.backgroundColor = DHColorDanger();
    _settingsBadge.layer.cornerRadius = 4;
    _settingsBadge.userInteractionEnabled = NO;
    _settingsBadge.hidden = YES;
    [settingsBtn addSubview:_settingsBadge];

    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithCustomView:settingsBtn];
}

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

        [_rootStack.topAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.topAnchor constant:10],
        [_rootStack.bottomAnchor constraintEqualToAnchor:_scrollView.contentLayoutGuide.bottomAnchor constant:-28],
        [_rootStack.leadingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.leadingAnchor constant:16],
        [_rootStack.trailingAnchor constraintEqualToAnchor:_scrollView.frameLayoutGuide.trailingAnchor constant:-16],
    ]];

    [_rootStack addArrangedSubview:[self buildHeroCard]];

    _errorBanner = [[DHInlineNoticeView alloc] init];
    _errorBanner.hidden = YES;
    [_rootStack addArrangedSubview:_errorBanner];

    [_rootStack addArrangedSubview:[self buildActiveCard]];
    [_rootStack addArrangedSubview:[self buildUpdateCard]];
}

- (UIView *)buildHeroCard {
    DHPaperCardView *card = [[DHPaperCardView alloc] init];
    card.cornerRadius = 22;

    _logoFrame = [[UIView alloc] init];
    _logoFrame.translatesAutoresizingMaskIntoConstraints = NO;
    _logoFrame.backgroundColor = UIColor.whiteColor;
    _logoFrame.layer.cornerRadius = 12;
    _logoFrame.layer.cornerCurve = kCACornerCurveContinuous;
    _logoFrame.layer.borderWidth = DHHairlineWidth();
    _logoFrame.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    _logoFrame.clipsToBounds = YES;

    UIImageView *logo = [[UIImageView alloc] init];
    logo.translatesAutoresizingMaskIntoConstraints = NO;
    logo.contentMode = UIViewContentModeScaleAspectFit;
    NSString *iconPath = [[NSBundle mainBundle] pathForResource:@"Icon" ofType:@"png"];
    if (iconPath.length) logo.image = [UIImage imageWithContentsOfFile:iconPath];
    [_logoFrame addSubview:logo];

    UILabel *brandTitle = [[UILabel alloc] init];
    brandTitle.text = @"IOSDecryptHub";
    brandTitle.font = DHFontCardTitle();
    brandTitle.textColor = DHColorInk();
    brandTitle.adjustsFontForContentSizeCategory = YES;

    _servicePill = [[DHStatusPillView alloc] init];

    UIStackView *topRow = [[UIStackView alloc] initWithArrangedSubviews:@[_logoFrame, brandTitle, [UIView new], _servicePill]];
    topRow.axis = UILayoutConstraintAxisHorizontal;
    topRow.alignment = UIStackViewAlignmentCenter;
    topRow.spacing = 12;

    _engineTile = [[DHStatTileView alloc] init];
    _enabledTile = [[DHStatTileView alloc] init];

    UIStackView *tilesRow = [[UIStackView alloc] initWithArrangedSubviews:@[_engineTile, _enabledTile]];
    tilesRow.axis = UILayoutConstraintAxisHorizontal;
    tilesRow.distribution = UIStackViewDistributionFillEqually;
    tilesRow.spacing = 12;

    UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[topRow, tilesRow]];
    v.axis = UILayoutConstraintAxisVertical;
    v.spacing = 18;
    v.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:v];

    [NSLayoutConstraint activateConstraints:@[
        [_logoFrame.widthAnchor constraintEqualToConstant:42],
        [_logoFrame.heightAnchor constraintEqualToConstant:42],
        [logo.topAnchor constraintEqualToAnchor:_logoFrame.topAnchor constant:4],
        [logo.bottomAnchor constraintEqualToAnchor:_logoFrame.bottomAnchor constant:-4],
        [logo.leadingAnchor constraintEqualToAnchor:_logoFrame.leadingAnchor constant:4],
        [logo.trailingAnchor constraintEqualToAnchor:_logoFrame.trailingAnchor constant:-4],

        [v.topAnchor constraintEqualToAnchor:card.topAnchor constant:18],
        [v.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-18],
        [v.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [v.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
    ]];
    return card;
}

- (UIView *)buildActiveCard {
    DHPaperCardView *card = [[DHPaperCardView alloc] init];
    card.cornerRadius = 20;

    UILabel *sectionTitle = [[UILabel alloc] init];
    sectionTitle.text = @"活跃目标";
    sectionTitle.font = DHFontBodySemibold();
    sectionTitle.textColor = DHColorInk();
    sectionTitle.adjustsFontForContentSizeCategory = YES;

    _activeCountPill = [[DHStatusPillView alloc] init];

    UIButton *manageBtn = [UIButton buttonWithType:UIButtonTypeSystem];
    [manageBtn setTitle:@"管理" forState:UIControlStateNormal];
    [manageBtn setImage:[UIImage systemImageNamed:@"chevron.right" withConfiguration:[UIImageSymbolConfiguration configurationWithPointSize:10 weight:UIImageSymbolWeightBold]] forState:UIControlStateNormal];
    manageBtn.tintColor = DHColorInkSoft();
    manageBtn.titleLabel.font = DHFontCaptionMedium();
    manageBtn.semanticContentAttribute = UISemanticContentAttributeForceRightToLeft;
    [manageBtn addTarget:self action:@selector(openEnabledApps) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *headerRow = [[UIStackView alloc] initWithArrangedSubviews:@[sectionTitle, _activeCountPill, [UIView new], manageBtn]];
    headerRow.axis = UILayoutConstraintAxisHorizontal;
    headerRow.alignment = UIStackViewAlignmentCenter;
    headerRow.spacing = 8;

    _activeScroll = [[UIScrollView alloc] init];
    _activeScroll.translatesAutoresizingMaskIntoConstraints = NO;
    _activeScroll.showsHorizontalScrollIndicator = NO;
    _activeScroll.alwaysBounceHorizontal = YES;

    _activeTilesStack = [[UIStackView alloc] init];
    _activeTilesStack.axis = UILayoutConstraintAxisHorizontal;
    _activeTilesStack.spacing = 10;
    _activeTilesStack.translatesAutoresizingMaskIntoConstraints = NO;
    [_activeScroll addSubview:_activeTilesStack];

    [NSLayoutConstraint activateConstraints:@[
        [_activeTilesStack.topAnchor constraintEqualToAnchor:_activeScroll.contentLayoutGuide.topAnchor],
        [_activeTilesStack.bottomAnchor constraintEqualToAnchor:_activeScroll.contentLayoutGuide.bottomAnchor],
        [_activeTilesStack.leadingAnchor constraintEqualToAnchor:_activeScroll.contentLayoutGuide.leadingAnchor],
        [_activeTilesStack.trailingAnchor constraintEqualToAnchor:_activeScroll.contentLayoutGuide.trailingAnchor],
        [_activeTilesStack.heightAnchor constraintEqualToAnchor:_activeScroll.frameLayoutGuide.heightAnchor],
        [_activeScroll.heightAnchor constraintEqualToConstant:114],
    ]];

    _emptyActiveButton = [[DHBentoCardControl alloc] init];
    _emptyActiveButton.cornerRadius = 14;
    _emptyActiveButton.backgroundColor = DHColorWash();
    [_emptyActiveButton addTarget:self action:@selector(openAppsTab) forControlEvents:UIControlEventTouchUpInside];

    UIImageView *emptyIcon = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"plus.app"]];
    emptyIcon.tintColor = DHColorInkSoft();
    emptyIcon.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:19 weight:UIImageSymbolWeightMedium];

    UILabel *emptyLabel = [[UILabel alloc] init];
    emptyLabel.text = @"启用目标应用";
    emptyLabel.font = DHFontSubheadline();
    emptyLabel.textColor = DHColorInkSoft();
    emptyLabel.adjustsFontForContentSizeCategory = YES;

    UIStackView *emptyStack = [[UIStackView alloc] initWithArrangedSubviews:@[emptyIcon, emptyLabel]];
    emptyStack.axis = UILayoutConstraintAxisHorizontal;
    emptyStack.alignment = UIStackViewAlignmentCenter;
    emptyStack.spacing = 8;
    emptyStack.userInteractionEnabled = NO;
    emptyStack.translatesAutoresizingMaskIntoConstraints = NO;
    [_emptyActiveButton addSubview:emptyStack];

    [NSLayoutConstraint activateConstraints:@[
        [_emptyActiveButton.heightAnchor constraintEqualToConstant:66],
        [emptyStack.centerXAnchor constraintEqualToAnchor:_emptyActiveButton.centerXAnchor],
        [emptyStack.centerYAnchor constraintEqualToAnchor:_emptyActiveButton.centerYAnchor],
    ]];

    UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[headerRow, _activeScroll, _emptyActiveButton]];
    v.axis = UILayoutConstraintAxisVertical;
    v.spacing = 14;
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

- (UIView *)buildUpdateCard {
    DHPaperCardView *card = [[DHPaperCardView alloc] init];
    card.cornerRadius = 20;

    _updateIcon = [[DHIconBadgeView alloc] initWithSymbol:@"arrow.triangle.2.circlepath" tone:DHStatusToneInfo size:40];

    _updateTitleLabel = [[UILabel alloc] init];
    _updateTitleLabel.font = DHFontBodySemibold();
    _updateTitleLabel.textColor = DHColorInk();
    _updateTitleLabel.adjustsFontForContentSizeCategory = YES;

    _updateSubLabel = [[UILabel alloc] init];
    _updateSubLabel.font = DHFontMonoCaption();
    _updateSubLabel.textColor = DHColorInkSoft();
    _updateSubLabel.adjustsFontForContentSizeCategory = YES;

    UIStackView *ts = [[UIStackView alloc] initWithArrangedSubviews:@[_updateTitleLabel, _updateSubLabel]];
    ts.axis = UILayoutConstraintAxisVertical;
    ts.spacing = 2;

    _updateBtn = [[DHActionPillButton alloc] init];
    [_updateBtn addTarget:self action:@selector(handleUpdateAction) forControlEvents:UIControlEventTouchUpInside];

    UIStackView *row = [[UIStackView alloc] initWithArrangedSubviews:@[_updateIcon, ts, _updateBtn]];
    row.axis = UILayoutConstraintAxisHorizontal;
    row.alignment = UIStackViewAlignmentCenter;
    row.spacing = 12;
    row.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:row];

    [NSLayoutConstraint activateConstraints:@[
        [row.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
        [row.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
        [row.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [row.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
    ]];
    return card;
}

#pragma mark - 渲染

- (void)renderAll {
    NSString *apiStatus = [_sessionStatus[@"apiStatus"] isKindOfClass:NSString.class] ? _sessionStatus[@"apiStatus"] : nil;
    NSString *svcText = @"同步中";
    DHStatusTone svcTone = DHStatusToneNeutral;
    if (_error.length) {
        svcText = @"未确认";
        svcTone = DHStatusToneWarning;
    } else if (_loaded) {
        if ([apiStatus isEqual:@"listening"]) { svcText = @"在线"; svcTone = DHStatusTonePositive; }
        else if ([apiStatus isEqual:@"starting"]) { svcText = @"启动中"; svcTone = DHStatusToneWarning; }
        else if ([apiStatus isEqual:@"port_busy"]) { svcText = @"端口占用"; svcTone = DHStatusToneDanger; }
        else { svcText = @"异常"; svcTone = DHStatusToneDanger; }
    }
    [_servicePill configureWithText:svcText tone:svcTone showDot:YES];

    [_engineTile configureWithSymbol:@"cpu"
                               value:_loaded ? [NSString stringWithFormat:@"%lu", (unsigned long)_agents.count] : @"—"
                               label:@"已登记引擎"
                                tone:(_agents.count > 0 ? DHStatusTonePositive : DHStatusToneNeutral)];
    [_enabledTile configureWithSymbol:@"bolt.shield.fill"
                                value:_loaded ? [NSString stringWithFormat:@"%lu", (unsigned long)_enabledCount] : @"—"
                                label:@"已启用应用"
                                 tone:(_enabledCount > 0 ? DHStatusToneInfo : DHStatusToneNeutral)];

    if (_error.length) {
        _errorBanner.hidden = NO;
        [_errorBanner configureWithMessage:_error tone:DHStatusToneWarning actionTitle:@"重试" target:self action:@selector(manualRefresh)];
    } else {
        _errorBanner.hidden = YES;
    }

    [_activeCountPill configureWithText:[NSString stringWithFormat:@"%lu", (unsigned long)_activeApps.count]
                                   tone:(_activeApps.count > 0 ? DHStatusTonePositive : DHStatusToneNeutral)
                                showDot:(_activeApps.count > 0)];
    BOOL hasActive = (_activeApps.count > 0);
    _activeScroll.hidden = !hasActive;
    _emptyActiveButton.hidden = hasActive;

    for (UIView *sub in _activeTilesStack.arrangedSubviews) {
        [_activeTilesStack removeArrangedSubview:sub];
        [sub removeFromSuperview];
    }
    NSUInteger limit = MIN(_activeApps.count, (NSUInteger)12);
    for (NSUInteger i = 0; i < limit; i++) {
        NSDictionary *app = _activeApps[i];
        NSString *bundle = app[@"bundleId"];
        BOOL allowed = [_scope containsObject:bundle];
        BOOL running = [app[@"running"] boolValue];
        NSDictionary *presence = _agents[bundle];

        DHHomeAppTile *tile = [[DHHomeAppTile alloc] init];
        [tile configureWithName:app[@"name"]
                       bundleId:bundle
                           icon:DHAppListIcon(bundle, nil, app[@"name"])
                         status:dh_home_short_status(allowed, running, presence)
                           tone:dh_home_tone(allowed, running, presence)];
        [tile addTarget:self action:@selector(openActiveAppTile:) forControlEvents:UIControlEventTouchUpInside];
        [_activeTilesStack addArrangedSubview:tile];
    }

    NSDictionary *meta = DHReadEngineMeta();
    NSString *currentVer = [meta[@"version"] isKindOfClass:NSString.class] ? meta[@"version"]
        : ([[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"—");
    NSString *variant = [meta[@"variant"] isKindOfClass:NSString.class] ? [meta[@"variant"] uppercaseString] : @"JB";

    if (_hasUpdate && _latestVersion.length) {
        [_updateIcon updateSymbol:@"arrow.down.circle.fill" tone:DHStatusTonePositive];
        _updateTitleLabel.text = [NSString stringWithFormat:@"发现 v%@", _latestVersion];
        _updateSubLabel.text = [NSString stringWithFormat:@"v%@ → v%@ · %@", currentVer, _latestVersion, variant];
        [_updateBtn configureWithTitle:@"更新" symbol:@"arrow.up.right" tone:DHStatusTonePositive solid:YES];
        [_updateBtn setLoading:NO];
    } else if (_checkedUpToDate) {
        [_updateIcon updateSymbol:@"checkmark.seal.fill" tone:DHStatusTonePositive];
        _updateTitleLabel.text = @"已是最新";
        _updateSubLabel.text = [NSString stringWithFormat:@"v%@ · %@", currentVer, variant];
        [_updateBtn configureWithTitle:@"检查" symbol:nil tone:DHStatusToneNeutral solid:NO];
        [_updateBtn setLoading:_checkingUpdate];
    } else {
        [_updateIcon updateSymbol:@"arrow.triangle.2.circlepath" tone:DHStatusToneInfo];
        _updateTitleLabel.text = @"软件更新";
        _updateSubLabel.text = [NSString stringWithFormat:@"v%@ · %@", currentVer, variant];
        [_updateBtn configureWithTitle:(_checkingUpdate ? @"检查中" : @"检查") symbol:nil tone:DHStatusToneNeutral solid:YES];
        [_updateBtn setLoading:_checkingUpdate];
    }
}

#pragma mark - 数据与交互

- (void)refreshUpdateState {
    NSString *pending = _latestVersion ?: DHPendingUpdateVersion();
    _latestVersion = pending;
    _hasUpdate = pending.length && DHCompareVersions(DHReadEngineMeta()[@"version"] ?: @"0", pending) == NSOrderedAscending;
    _settingsBadge.hidden = !_hasUpdate;
    self.navigationItem.rightBarButtonItem.customView.accessibilityLabel = _hasUpdate
        ? [NSString stringWithFormat:@"设置（发现新版本 %@）", _latestVersion]
        : @"设置";
    [self renderAll];
}

- (void)manualRefresh {
    DHHapticLight();
    [self refresh];
}

- (void)refresh {
    if (_loading) return;
    _loading = YES;
    dispatch_async(_requests, ^{
        NSDictionary *reply = DHDeviceRequest(@"list_installed_apps", @{});
        NSDictionary *data = DHDeviceResponseData(reply);
        NSDictionary *status = IDHSessionRequest(@{@"action": @"registrations"});
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_loading = NO;
            [self->_refreshControl endRefreshing];
            if (!DHManagerCatalogueIsValid(data) || ![status[@"ok"] boolValue] || ![status[@"agents"] isKindOfClass:NSDictionary.class]) {
                self->_error = DHDeviceResponseData(reply) ? @"设备状态读取失败；保留上次结果" : DHDeviceErrorText(reply);
                [self renderAll];
                return;
            }
            self->_apps = data[@"apps"];
            self->_scope = [NSSet setWithArray:data[@"scope"]];
            self->_agents = status[@"agents"];
            self->_sessionStatus = status;
            self->_error = nil;
            self->_loaded = YES;

            NSUInteger enabled = 0;
            NSMutableArray *reg = [NSMutableArray array];
            NSMutableArray *en = [NSMutableArray array];
            for (NSDictionary *app in self->_apps) {
                NSString *bundle = app[@"bundleId"];
                if (DHIsProtectedCoreBundle(bundle)) continue;
                BOOL inScope = [self->_scope containsObject:bundle];
                NSDictionary *presence = self->_agents[bundle];
                if (inScope) enabled++;
                if (presence.count) [reg addObject:app];
                else if (inScope) [en addObject:app];
            }
            [reg addObjectsFromArray:en];
            self->_enabledCount = enabled;
            self->_activeApps = reg;
            [self renderAll];
        });
    });
}

- (void)handleUpdateAction {
    if (_hasUpdate) {
        DHHapticLight();
        if (DHOpenPackageManager()) return;
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"通过包管理器更新"
                                                                       message:@"请在 Sileo 或 Zebra 添加 https://ios.decrypthub.com 搜索 IOSDecryptHub。"
                                                                preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleDefault handler:nil]];
        [self presentViewController:alert animated:YES completion:nil];
        return;
    }
    if (_checkingUpdate) return;
    DHHapticLight();
    _checkingUpdate = YES;
    _checkedUpToDate = NO;
    [self renderAll];

    DHFetchLatestRelease(^(NSDictionary *_Nullable info, NSError *_Nullable error) {
        self->_checkingUpdate = NO;
        if (error) {
            DHHapticWarning();
            [self refreshUpdateState];
            DHShowToast(self, @"检查更新失败", DHStatusToneDanger);
            return;
        }
        NSString *candidate = info[@"version"];
        if (candidate.length) self->_latestVersion = candidate;
        [self refreshUpdateState];
        if (!self->_hasUpdate) {
            self->_checkedUpToDate = YES;
            [self renderAll];
            DHHapticSuccess();
            DHShowToast(self, @"当前已是最新版本", DHStatusTonePositive);
        } else {
            DHHapticSuccess();
            DHShowToast(self, [NSString stringWithFormat:@"发现新版本 v%@", self->_latestVersion], DHStatusTonePositive);
        }
    });
}

- (void)openSettings {
    DHHapticLight();
    [self.navigationController pushViewController:[[DHSettingsViewController alloc] init] animated:YES];
}

- (void)openAppsTab {
    DHHapticSelection();
    if (self.tabBarController.viewControllers.count >= 2) self.tabBarController.selectedIndex = 1;
}

- (void)openEnabledApps {
    DHHapticSelection();
    UITabBarController *tabs = self.tabBarController;
    if (!tabs || tabs.viewControllers.count < 2) return;
    tabs.selectedIndex = 1;
    UINavigationController *nav = [tabs.viewControllers[1] isKindOfClass:UINavigationController.class] ? tabs.viewControllers[1] : nil;
    if ([nav.topViewController isKindOfClass:DHRootViewController.class]) {
        [(DHRootViewController *)nav.topViewController selectEnabledFilter];
    }
}

- (void)openActiveAppTile:(DHHomeAppTile *)sender {
    if (!sender.bundleId.length) return;
    DHHapticLight();
    [self.navigationController pushViewController:[[DHAppStatusViewController alloc] initWithBundleId:sender.bundleId name:sender.appName] animated:YES];
}

@end
