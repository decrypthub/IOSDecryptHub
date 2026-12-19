// Manager is a local device client, not an analysis workbench.
#import "DHRootViewController.h"
#import "DHAppStatusViewController.h"
#import "DHDesignSystem.h"
#import "DHDeviceClient.h"
#import "DHManagerState.h"
#import "../src/session/idh_session_ipc.h"
#import "dh_shared.h"
#import "DHAppEnumerator.h"
#import <QuartzCore/QuartzCore.h>
#import <math.h>

#pragma mark - 三档筛选控件（个人 / 系统 / 已启用）

@interface DHManagerAppFilterControl : UIControl
@property (nonatomic) NSInteger selectedSegmentIndex;
- (void)updateForTraitCollection:(UITraitCollection *)traits;
- (void)updateCountsPersonal:(NSUInteger)personalCount system:(NSUInteger)systemCount enabled:(NSUInteger)enabledCount loaded:(BOOL)loaded;
@end

@implementation DHManagerAppFilterControl {
    NSArray<UIButton *> *_buttons;
    UIStackView *_stack;
    NSUInteger _personalCount;
    NSUInteger _systemCount;
    NSUInteger _enabledCount;
    BOOL _hasCounts;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = DHColorWash();
        self.layer.cornerRadius = 12;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.layer.borderWidth = DHHairlineWidth();
        self.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;

        NSArray<NSString *> *titles = @[@"个人", @"系统", @"已启用"];
        NSArray<NSString *> *ids = @[@"manager.app-filter.all", @"manager.app-filter.system", @"manager.app-filter.enabled"];
        NSMutableArray<UIButton *> *buttons = [NSMutableArray array];
        for (NSUInteger i = 0; i < titles.count; i++) {
            UIButton *button = [UIButton buttonWithType:UIButtonTypeCustom];
            button.tag = (NSInteger)i;
            [button setTitle:titles[i] forState:UIControlStateNormal];
            button.accessibilityIdentifier = ids[i];
            button.titleLabel.numberOfLines = 0;
            button.titleLabel.textAlignment = NSTextAlignmentCenter;
            button.titleLabel.adjustsFontForContentSizeCategory = YES;
            button.titleLabel.adjustsFontSizeToFitWidth = YES;
            button.titleLabel.minimumScaleFactor = 0.82;
            button.layer.cornerRadius = 9;
            button.layer.cornerCurve = kCACornerCurveContinuous;
            [button.heightAnchor constraintGreaterThanOrEqualToConstant:36].active = YES;
            [button.widthAnchor constraintGreaterThanOrEqualToConstant:44].active = YES;
            [button addTarget:self action:@selector(selectFilter:) forControlEvents:UIControlEventTouchUpInside];
            [buttons addObject:button];
        }
        _buttons = buttons;
        _stack = [[UIStackView alloc] initWithArrangedSubviews:_buttons];
        _stack.spacing = 4;
        _stack.alignment = UIStackViewAlignmentFill;
        _stack.distribution = UIStackViewDistributionFillEqually;
        _stack.translatesAutoresizingMaskIntoConstraints = NO;
        [self addSubview:_stack];

        [NSLayoutConstraint activateConstraints:@[
            [_stack.topAnchor constraintEqualToAnchor:self.topAnchor constant:3],
            [_stack.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-3],
            [_stack.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:3],
            [_stack.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-3],
        ]];

        [self updateForTraitCollection:self.traitCollection];
        self.selectedSegmentIndex = 0;
    }
    return self;
}

- (void)updateForTraitCollection:(UITraitCollection *)traits {
    UILayoutConstraintAxis axis = UIContentSizeCategoryIsAccessibilityCategory(traits.preferredContentSizeCategory)
        ? UILayoutConstraintAxisVertical
        : UILayoutConstraintAxisHorizontal;
    UIFont *font = [[UIFontMetrics metricsForTextStyle:UIFontTextStyleSubheadline]
        scaledFontForFont:[UIFont systemFontOfSize:13 weight:UIFontWeightMedium]
        compatibleWithTraitCollection:traits];
    _stack.axis = axis;
    for (UIButton *button in _buttons) {
        button.titleLabel.font = font;
    }
    self.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:traits].CGColor;
    [self refreshButtonAppearances];
    [self invalidateIntrinsicContentSize];
}

- (void)updateCountsPersonal:(NSUInteger)personalCount system:(NSUInteger)systemCount enabled:(NSUInteger)enabledCount loaded:(BOOL)loaded {
    if (_hasCounts == loaded && _personalCount == personalCount && _systemCount == systemCount && _enabledCount == enabledCount) return;
    _hasCounts = loaded;
    _personalCount = personalCount;
    _systemCount = systemCount;
    _enabledCount = enabledCount;
    [_buttons[0] setTitle:(loaded ? [NSString stringWithFormat:@"个人 %lu", (unsigned long)personalCount] : @"个人") forState:UIControlStateNormal];
    [_buttons[1] setTitle:(loaded ? [NSString stringWithFormat:@"系统 %lu", (unsigned long)systemCount] : @"系统") forState:UIControlStateNormal];
    [_buttons[2] setTitle:(loaded ? [NSString stringWithFormat:@"已启用 %lu", (unsigned long)enabledCount] : @"已启用") forState:UIControlStateNormal];
}

- (void)refreshButtonAppearances {
    for (UIButton *button in _buttons) {
        BOOL selected = (button.tag == _selectedSegmentIndex);
        button.selected = selected;
        button.backgroundColor = selected ? DHColorSurface() : UIColor.clearColor;
        [button setTitleColor:(selected ? DHColorInk() : DHColorInkSoft()) forState:UIControlStateNormal];
        button.layer.borderWidth = selected ? DHHairlineWidth() : 0;
        button.layer.borderColor = selected
            ? [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor
            : UIColor.clearColor.CGColor;
        button.layer.shadowColor = UIColor.blackColor.CGColor;
        button.layer.shadowOpacity = selected ? 0.06 : 0;
        button.layer.shadowRadius = 3;
        button.layer.shadowOffset = CGSizeMake(0, 1);
        button.accessibilityTraits = UIAccessibilityTraitButton | (selected ? UIAccessibilityTraitSelected : 0);
    }
}

- (void)setSelectedSegmentIndex:(NSInteger)index {
    if (index < 0 || index >= (NSInteger)_buttons.count) return;
    _selectedSegmentIndex = index;
    [self refreshButtonAppearances];
}

- (void)selectFilter:(UIButton *)sender {
    if (self.selectedSegmentIndex == sender.tag) return;
    DHHapticSelection();
    [UIView animateWithDuration:0.18 animations:^{
        self.selectedSegmentIndex = sender.tag;
    }];
    [self sendActionsForControlEvents:UIControlEventValueChanged];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    [self updateForTraitCollection:self.traitCollection];
}

- (CGSize)sizeThatFits:(CGSize)size {
    CGFloat width = 0, height = 0;
    for (UIButton *button in _buttons) {
        CGSize title = [button.titleLabel sizeThatFits:CGSizeMake(MAX(1, size.width - 28), CGFLOAT_MAX)];
        CGFloat buttonWidth = MAX(44, ceil(title.width) + 18);
        CGFloat buttonHeight = MAX(36, ceil(title.height) + 14);
        if (_stack.axis == UILayoutConstraintAxisVertical) {
            width = MAX(width, buttonWidth);
            height += buttonHeight;
        } else {
            width += buttonWidth;
            height = MAX(height, buttonHeight);
        }
    }
    if (_stack.axis == UILayoutConstraintAxisVertical) height += _stack.spacing * 2 + 6;
    else { width += _stack.spacing * 2 + 6; height += 6; }
    return CGSizeMake(width, height);
}

- (CGSize)intrinsicContentSize { return [self sizeThatFits:CGSizeMake(CGFLOAT_MAX, CGFLOAT_MAX)]; }

@end

#pragma mark - 应用列表单元格

@interface DHAppRowCell : UITableViewCell
@property (nonatomic, strong, readonly) UISwitch *toggleSwitch;
- (void)configureWithName:(NSString *)name
                 bundleId:(NSString *)bundleId
                     icon:(UIImage *)icon
               statusText:(NSString *)statusText
               statusTone:(DHStatusTone)tone
            protectedCore:(BOOL)protectedCore
                  allowed:(BOOL)allowed
            switchEnabled:(BOOL)switchEnabled
                   saving:(BOOL)saving
                   target:(id)target
                   action:(SEL)action;
@end

@implementation DHAppRowCell {
    UIView *_iconFrame;
    UIImageView *_iconView;
    UILabel *_nameLabel;
    DHStatusPillView *_statusPill;
    UIActivityIndicatorView *_spinner;
    DHStatusPillView *_lockPill;
}

- (instancetype)initWithStyle:(UITableViewCellStyle)style reuseIdentifier:(nullable NSString *)reuseIdentifier {
    if ((self = [super initWithStyle:style reuseIdentifier:reuseIdentifier])) {
        self.backgroundColor = DHColorSurface();
        self.contentView.backgroundColor = UIColor.clearColor;
        UIView *selectedBg = [[UIView alloc] init];
        selectedBg.backgroundColor = DHColorWash();
        self.selectedBackgroundView = selectedBg;

        _iconFrame = [[UIView alloc] init];
        _iconFrame.translatesAutoresizingMaskIntoConstraints = NO;
        _iconFrame.backgroundColor = DHColorWash();
        _iconFrame.layer.cornerRadius = 10;
        _iconFrame.layer.cornerCurve = kCACornerCurveContinuous;
        _iconFrame.layer.borderWidth = DHHairlineWidth();
        _iconFrame.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
        _iconFrame.clipsToBounds = YES;

        _iconView = [[UIImageView alloc] init];
        _iconView.translatesAutoresizingMaskIntoConstraints = NO;
        _iconView.contentMode = UIViewContentModeScaleAspectFill;
        [_iconFrame addSubview:_iconView];

        _nameLabel = [[UILabel alloc] init];
        _nameLabel.font = DHFontBodySemibold();
        _nameLabel.textColor = DHColorInk();
        _nameLabel.adjustsFontForContentSizeCategory = YES;
        _nameLabel.numberOfLines = 1;
        _nameLabel.lineBreakMode = NSLineBreakByTruncatingTail;

        _statusPill = [[DHStatusPillView alloc] init];
        UIView *pillWrap = [[UIView alloc] init];
        pillWrap.translatesAutoresizingMaskIntoConstraints = NO;
        _statusPill.translatesAutoresizingMaskIntoConstraints = NO;
        [pillWrap addSubview:_statusPill];
        [NSLayoutConstraint activateConstraints:@[
            [_statusPill.topAnchor constraintEqualToAnchor:pillWrap.topAnchor constant:2],
            [_statusPill.bottomAnchor constraintEqualToAnchor:pillWrap.bottomAnchor],
            [_statusPill.leadingAnchor constraintEqualToAnchor:pillWrap.leadingAnchor],
            [_statusPill.trailingAnchor constraintLessThanOrEqualToAnchor:pillWrap.trailingAnchor],
        ]];

        UIStackView *infoStack = [[UIStackView alloc] initWithArrangedSubviews:@[_nameLabel, pillWrap]];
        infoStack.axis = UILayoutConstraintAxisVertical;
        infoStack.spacing = 4;
        infoStack.alignment = UIStackViewAlignmentFill;
        infoStack.translatesAutoresizingMaskIntoConstraints = NO;

        _spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
        _spinner.hidesWhenStopped = YES;
        _spinner.hidden = YES;

        _lockPill = [[DHStatusPillView alloc] init];
        [_lockPill configureWithText:@"核心保护" symbol:@"lock.fill" tone:DHStatusToneNeutral];
        _lockPill.hidden = YES;

        _toggleSwitch = [[UISwitch alloc] init];
        _toggleSwitch.onTintColor = DHColorPositive();
        [_toggleSwitch setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [_toggleSwitch setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        UIStackView *trailingStack = [[UIStackView alloc] initWithArrangedSubviews:@[_spinner, _lockPill, _toggleSwitch]];
        trailingStack.axis = UILayoutConstraintAxisHorizontal;
        trailingStack.alignment = UIStackViewAlignmentCenter;
        trailingStack.spacing = 6;
        trailingStack.translatesAutoresizingMaskIntoConstraints = NO;
        [trailingStack setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        UIStackView *root = [[UIStackView alloc] initWithArrangedSubviews:@[_iconFrame, infoStack, trailingStack]];
        root.axis = UILayoutConstraintAxisHorizontal;
        root.alignment = UIStackViewAlignmentCenter;
        root.spacing = 12;
        root.translatesAutoresizingMaskIntoConstraints = NO;
        [self.contentView addSubview:root];

        [NSLayoutConstraint activateConstraints:@[
            [_iconFrame.widthAnchor constraintEqualToConstant:44],
            [_iconFrame.heightAnchor constraintEqualToConstant:44],
            [_iconView.topAnchor constraintEqualToAnchor:_iconFrame.topAnchor],
            [_iconView.bottomAnchor constraintEqualToAnchor:_iconFrame.bottomAnchor],
            [_iconView.leadingAnchor constraintEqualToAnchor:_iconFrame.leadingAnchor],
            [_iconView.trailingAnchor constraintEqualToAnchor:_iconFrame.trailingAnchor],

            [root.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:12],
            [root.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-12],
            [root.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:16],
            [root.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-16],
        ]];
    }
    return self;
}

- (void)prepareForReuse {
    [super prepareForReuse];
    [_toggleSwitch removeTarget:nil action:NULL forControlEvents:UIControlEventAllEvents];
    [_spinner stopAnimating];
    _spinner.hidden = YES;
    _lockPill.hidden = YES;
    _toggleSwitch.hidden = NO;
}

- (void)configureWithName:(NSString *)name
                 bundleId:(NSString *)bundleId
                     icon:(UIImage *)icon
               statusText:(NSString *)statusText
               statusTone:(DHStatusTone)tone
            protectedCore:(BOOL)protectedCore
                  allowed:(BOOL)allowed
            switchEnabled:(BOOL)switchEnabled
                   saving:(BOOL)saving
                   target:(id)target
                   action:(SEL)action {
    _iconView.image = icon;
    _nameLabel.text = name.length ? name : bundleId;
    [_statusPill configureWithText:statusText tone:tone showDot:YES];

    _lockPill.hidden = !protectedCore;
    _toggleSwitch.hidden = protectedCore;

    _toggleSwitch.on = allowed;
    _toggleSwitch.enabled = switchEnabled && !protectedCore;
    _toggleSwitch.accessibilityIdentifier = bundleId;
    _toggleSwitch.accessibilityLabel = [NSString stringWithFormat:@"%@的后续注入", name.length ? name : bundleId];
    [_toggleSwitch removeTarget:nil action:NULL forControlEvents:UIControlEventAllEvents];
    if (!protectedCore) {
        [_toggleSwitch addTarget:target action:action forControlEvents:UIControlEventValueChanged];
    }

    _spinner.hidden = !saving;
    if (saving) [_spinner startAnimating];
    else [_spinner stopAnimating];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection]) {
        _iconFrame.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    }
}

@end

#pragma mark - 空状态单元格

@interface DHEmptyStateCell : UITableViewCell
- (void)configureWithSymbol:(nullable NSString *)symbol
                       tone:(DHStatusTone)tone
                      title:(NSString *)title
                   subtitle:(nullable NSString *)subtitle
                    loading:(BOOL)loading;
@end

@implementation DHEmptyStateCell {
    DHIconBadgeView *_badge;
    UIActivityIndicatorView *_spinner;
    UILabel *_titleLabel;
    UILabel *_subtitleLabel;
}

- (instancetype)initWithStyle:(UITableViewCellStyle)style reuseIdentifier:(nullable NSString *)reuseIdentifier {
    if ((self = [super initWithStyle:style reuseIdentifier:reuseIdentifier])) {
        self.backgroundColor = DHColorSurface();
        self.selectionStyle = UITableViewCellSelectionStyleNone;

        _badge = [[DHIconBadgeView alloc] initWithSymbol:@"app.dashed" tone:DHStatusToneNeutral size:42];
        _spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
        _spinner.hidesWhenStopped = YES;

        _titleLabel = [[UILabel alloc] init];
        _titleLabel.font = DHFontBodyMedium();
        _titleLabel.textColor = DHColorInk();
        _titleLabel.textAlignment = NSTextAlignmentCenter;
        _titleLabel.adjustsFontForContentSizeCategory = YES;
        _titleLabel.numberOfLines = 0;

        _subtitleLabel = [[UILabel alloc] init];
        _subtitleLabel.font = DHFontCaption();
        _subtitleLabel.textColor = DHColorInkSoft();
        _subtitleLabel.textAlignment = NSTextAlignmentCenter;
        _subtitleLabel.adjustsFontForContentSizeCategory = YES;
        _subtitleLabel.numberOfLines = 0;

        UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[_badge, _spinner, _titleLabel, _subtitleLabel]];
        stack.axis = UILayoutConstraintAxisVertical;
        stack.alignment = UIStackViewAlignmentCenter;
        stack.spacing = 8;
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        [self.contentView addSubview:stack];

        [NSLayoutConstraint activateConstraints:@[
            [stack.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:28],
            [stack.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-28],
            [stack.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:24],
            [stack.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-24],
        ]];
    }
    return self;
}

- (void)configureWithSymbol:(nullable NSString *)symbol
                       tone:(DHStatusTone)tone
                      title:(NSString *)title
                   subtitle:(nullable NSString *)subtitle
                    loading:(BOOL)loading {
    _badge.hidden = loading || !symbol.length;
    if (symbol.length) [_badge updateSymbol:symbol tone:tone];
    _spinner.hidden = !loading;
    if (loading) [_spinner startAnimating];
    else [_spinner stopAnimating];
    _titleLabel.text = title;
    _subtitleLabel.text = subtitle;
    _subtitleLabel.hidden = (subtitle.length == 0);
}

@end

#pragma mark - 应用管理控制器

static DHStatusTone dh_runtime_tone(BOOL allowed, BOOL running, NSDictionary *presence) {
    if (presence.count) return allowed ? DHStatusTonePositive : DHStatusToneWarning;
    if (running) return allowed ? DHStatusToneInfo : DHStatusToneNeutral;
    return allowed ? DHStatusToneAqua : DHStatusToneNeutral;
}

static NSString *dh_compact_runtime_text(BOOL allowed, BOOL running, NSDictionary *presence) {
    if (presence.count) return allowed ? @"引擎已登记" : @"已关注入 · 仍驻留";
    if (running) return allowed ? @"运行中 · 待确认" : @"运行中";
    return allowed ? @"待启动生效" : @"未运行";
}

@interface DHRootViewController () <UISearchResultsUpdating>
@end

@implementation DHRootViewController {
    NSArray<NSDictionary *> *_apps;
    NSArray<NSDictionary *> *_visible;
    NSSet<NSString *> *_scope;
    NSDictionary *_agents;
    UISearchController *_search;
    DHManagerAppFilterControl *_filter;
    UIView *_headerContainer;
    DHInlineNoticeView *_errorBanner;
    dispatch_queue_t _requests;
    NSTimer *_timer;
    NSMutableSet<NSString *> *_saving;
    NSString *_error;
    BOOL _loading;
    BOOL _loaded;
    NSUInteger _epoch;
    CGFloat _lastHeaderWidth;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    _apps = @[];
    _visible = @[];
    _scope = [NSSet set];
    _agents = @{};
    _saving = [NSMutableSet set];
    _requests = dispatch_queue_create("com.iosdecrypthub.manager.apps", DISPATCH_QUEUE_SERIAL);

    self.title = @"应用";
    DHConfigureTableView(self.tableView);
    self.tableView.rowHeight = UITableViewAutomaticDimension;
    self.tableView.estimatedRowHeight = 76;
    self.tableView.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    self.tableView.separatorInset = UIEdgeInsetsMake(0, 72, 0, 0);
    [self.tableView registerClass:DHAppRowCell.class forCellReuseIdentifier:@"app"];
    [self.tableView registerClass:DHEmptyStateCell.class forCellReuseIdentifier:@"empty"];

    [self buildHeaderView];

    _search = [[UISearchController alloc] initWithSearchResultsController:nil];
    _search.searchResultsUpdater = self;
    _search.obscuresBackgroundDuringPresentation = NO;
    _search.searchBar.placeholder = @"搜索应用名称或 Bundle ID";
    self.navigationItem.searchController = _search;
    self.navigationItem.hidesSearchBarWhenScrolling = NO;
    self.definesPresentationContext = YES;

    self.refreshControl = [[UIRefreshControl alloc] init];
    self.refreshControl.tintColor = DHColorInkSoft();
    [self.refreshControl addTarget:self action:@selector(manualRefresh) forControlEvents:UIControlEventValueChanged];
}

- (void)buildHeaderView {
    _headerContainer = [[UIView alloc] initWithFrame:CGRectZero];
    _headerContainer.backgroundColor = UIColor.clearColor;

    _filter = [[DHManagerAppFilterControl alloc] init];
    _filter.translatesAutoresizingMaskIntoConstraints = NO;
    _filter.selectedSegmentIndex = 0;
    [_filter addTarget:self action:@selector(filterChanged) forControlEvents:UIControlEventValueChanged];

    _errorBanner = [[DHInlineNoticeView alloc] init];
    _errorBanner.translatesAutoresizingMaskIntoConstraints = NO;
    _errorBanner.hidden = YES;

    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[_filter, _errorBanner]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 10;
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [_headerContainer addSubview:stack];

    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:_headerContainer.topAnchor constant:8],
        [stack.bottomAnchor constraintEqualToAnchor:_headerContainer.bottomAnchor constant:-4],
        [stack.leadingAnchor constraintEqualToAnchor:_headerContainer.leadingAnchor constant:16],
        [stack.trailingAnchor constraintEqualToAnchor:_headerContainer.trailingAnchor constant:-16],
    ]];

    [self updateHeaderMetrics];
    self.tableView.tableHeaderView = _headerContainer;
}

- (void)selectEnabledFilter {
    [self loadViewIfNeeded];
    if (_filter.selectedSegmentIndex != 2) {
        _filter.selectedSegmentIndex = 2;
        [self rebuild];
    }
}

- (void)updateHeaderMetrics {
    NSUInteger personalCount = 0;
    NSUInteger systemCount = 0;
    NSUInteger enabledCount = 0;
    NSString *selfBundle = NSBundle.mainBundle.bundleIdentifier;
    for (NSDictionary *app in _apps) {
        NSString *bundle = app[@"bundleId"];
        if ([bundle isEqual:selfBundle]) continue;
        BOOL isSystem = [app[@"kind"] isEqual:@"system"];
        if (isSystem) systemCount++;
        else personalCount++;
        if ([_scope containsObject:bundle]) enabledCount++;
    }

    [_filter updateCountsPersonal:personalCount system:systemCount enabled:enabledCount loaded:_loaded];

    if (_error.length) {
        _errorBanner.hidden = NO;
        [_errorBanner configureWithMessage:_error tone:DHStatusToneWarning actionTitle:@"重试" target:self action:@selector(manualRefresh)];
    } else {
        _errorBanner.hidden = YES;
    }

    [self layoutHeaderIfNeeded:YES];
}

- (void)layoutHeaderIfNeeded:(BOOL)force {
    CGFloat width = CGRectGetWidth(self.tableView.bounds);
    if (width <= 0) return;
    if (!force && fabs(width - _lastHeaderWidth) < 0.5) return;
    _lastHeaderWidth = width;
    [_filter updateForTraitCollection:self.traitCollection];

    _headerContainer.frame = CGRectMake(0, 0, width, 10);
    [_headerContainer setNeedsLayout];
    [_headerContainer layoutIfNeeded];
    CGSize target = CGSizeMake(width, UILayoutFittingCompressedSize.height);
    CGFloat height = ceil([_headerContainer systemLayoutSizeFittingSize:target
                                          withHorizontalFittingPriority:UILayoutPriorityRequired
                                                verticalFittingPriority:UILayoutPriorityFittingSizeLevel].height);
    CGRect frame = CGRectMake(0, 0, width, MAX(1, height));
    if (!CGRectEqualToRect(_headerContainer.frame, frame) || self.tableView.tableHeaderView != _headerContainer) {
        _headerContainer.frame = frame;
        self.tableView.tableHeaderView = _headerContainer;
    }
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    [self layoutHeaderIfNeeded:NO];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if (![previousTraitCollection.preferredContentSizeCategory isEqualToString:self.traitCollection.preferredContentSizeCategory]) {
        [self layoutHeaderIfNeeded:YES];
    }
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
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

- (void)manualRefresh {
    DHHapticLight();
    [self refresh];
}

- (void)refresh {
    if (_loading || _saving.count) return;
    _loading = YES;
    NSUInteger epoch = ++_epoch;
    dispatch_async(_requests, ^{
        NSDictionary *reply = DHDeviceRequest(@"list_installed_apps", @{});
        NSDictionary *data = DHDeviceResponseData(reply);
        NSDictionary *status = IDHSessionRequest(@{@"action": @"registrations"});
        dispatch_async(dispatch_get_main_queue(), ^{
            if (epoch != self->_epoch) return;
            self->_loading = NO;
            [self.refreshControl endRefreshing];
            if (!DHManagerCatalogueIsValid(data) || ![status[@"ok"] boolValue] || ![status[@"agents"] isKindOfClass:NSDictionary.class]) {
                self->_error = DHDeviceResponseData(reply) ? @"设备状态读取失败；保留上次结果" : DHDeviceErrorText(reply);
                [self updateHeaderMetrics];
                [self.tableView reloadData];
                return;
            }
            BOOL changed = ![self->_apps isEqual:data[@"apps"]]
                || ![self->_scope isEqual:[NSSet setWithArray:data[@"scope"]]]
                || ![self->_agents isEqual:status[@"agents"]]
                || self->_error
                || !self->_loaded;
            self->_apps = data[@"apps"];
            self->_scope = [NSSet setWithArray:data[@"scope"]];
            self->_agents = status[@"agents"];
            self->_error = nil;
            self->_loaded = YES;
            if (changed) [self rebuild];
        });
    });
}

- (void)rebuild {
    NSString *query = [_search.searchBar.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet] ?: @"";
    NSMutableArray *rows = [NSMutableArray array];
    NSString *selfBundle = NSBundle.mainBundle.bundleIdentifier;
    NSInteger seg = _filter.selectedSegmentIndex;

    for (NSDictionary *app in _apps) {
        NSString *bundle = app[@"bundleId"];
        if ([bundle isEqual:selfBundle]) continue;
        BOOL isSystem = [app[@"kind"] isEqual:@"system"];
        BOOL enabled = [_scope containsObject:bundle];
        if (seg == 0 && isSystem) continue;
        if (seg == 1 && !isSystem) continue;
        if (seg == 2 && !enabled) continue;
        if (query.length && ![app[@"name"] localizedCaseInsensitiveContainsString:query] && ![bundle localizedCaseInsensitiveContainsString:query]) continue;
        [rows addObject:app];
    }
    _visible = rows;
    [self updateHeaderMetrics];
    [self.tableView reloadData];
}

- (void)filterChanged { [self rebuild]; }
- (void)updateSearchResultsForSearchController:(__unused UISearchController *)controller { [self rebuild]; }

#pragma mark - UITableViewDataSource / Delegate

- (NSInteger)tableView:(__unused UITableView *)tableView numberOfRowsInSection:(__unused NSInteger)section {
    return MAX((NSUInteger)1, _visible.count);
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForHeaderInSection:(__unused NSInteger)section {
    NSString *query = [_search.searchBar.text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if (query.length) return [NSString stringWithFormat:@"%lu 项结果", (unsigned long)_visible.count];
    return nil;
}

- (NSString *)tableView:(__unused UITableView *)tableView titleForFooterInSection:(__unused NSInteger)section {
    return nil;
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    if (!_visible.count) {
        DHEmptyStateCell *cell = [tableView dequeueReusableCellWithIdentifier:@"empty" forIndexPath:indexPath];
        if (!_loaded && !_error) {
            [cell configureWithSymbol:nil tone:DHStatusToneNeutral title:@"正在读取应用…" subtitle:nil loading:YES];
        } else if (_error && !_loaded) {
            [cell configureWithSymbol:@"exclamationmark.triangle" tone:DHStatusToneDanger title:@"服务暂不可用" subtitle:_error loading:NO];
        } else if (_filter.selectedSegmentIndex == 2) {
            [cell configureWithSymbol:@"app.dashed" tone:DHStatusToneNeutral title:@"暂无已启用应用" subtitle:nil loading:NO];
        } else {
            [cell configureWithSymbol:@"magnifyingglass" tone:DHStatusToneNeutral title:@"无匹配应用" subtitle:nil loading:NO];
        }
        return cell;
    }

    DHAppRowCell *cell = [tableView dequeueReusableCellWithIdentifier:@"app" forIndexPath:indexPath];
    NSDictionary *app = _visible[indexPath.row];
    NSString *bundle = app[@"bundleId"];
    BOOL allowed = [_scope containsObject:bundle];
    BOOL running = [app[@"running"] boolValue];
    NSDictionary *presence = _agents[bundle];
    BOOL saving = [_saving containsObject:bundle];
    BOOL protectedCore = DHIsProtectedCoreBundle(bundle);

    [cell configureWithName:app[@"name"]
                   bundleId:bundle
                       icon:DHAppListIcon(bundle, nil, app[@"name"])
                 statusText:dh_compact_runtime_text(allowed, running, presence)
                 statusTone:dh_runtime_tone(allowed, running, presence)
              protectedCore:protectedCore
                    allowed:allowed
              switchEnabled:(_loaded && !_error && !saving)
                     saving:saving
                     target:self
                     action:@selector(toggleScope:)];
    return cell;
}

- (void)toggleScope:(UISwitch *)sender {
    NSString *bundle = sender.accessibilityIdentifier;
    BOOL enabled = sender.on;
    if (!bundle.length || [_saving containsObject:bundle] || DHIsProtectedCoreBundle(bundle)) return;
    DHHapticLight();
    [_saving addObject:bundle];
    ++_epoch;
    _loading = NO;
    sender.enabled = NO;
    [self.tableView reloadData];

    NSDictionary *arguments = @{@"add": enabled ? @[bundle] : @[], @"remove": enabled ? @[] : @[bundle]};
    dispatch_async(_requests, ^{
        NSDictionary *reply = DHDeviceRequest(@"set_injection_scope", arguments);
        NSDictionary *data = DHDeviceResponseData(reply);
        dispatch_async(dispatch_get_main_queue(), ^{
            [self->_saving removeObject:bundle];
            if ([data[@"scope"] isKindOfClass:NSArray.class]) {
                self->_scope = [NSSet setWithArray:data[@"scope"]];
                DHHapticSuccess();
            } else {
                DHHapticWarning();
                UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"注入许可结果未确认"
                                                                               message:DHDeviceErrorText(reply)
                                                                        preferredStyle:UIAlertControllerStyleAlert];
                [alert addAction:[UIAlertAction actionWithTitle:@"好" style:UIAlertActionStyleCancel handler:nil]];
                [self presentViewController:alert animated:YES completion:nil];
            }
            [self rebuild];
            [self refresh];
        });
    });
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (!_visible.count) return;
    NSDictionary *app = _visible[indexPath.row];
    [self.navigationController pushViewController:[[DHAppStatusViewController alloc] initWithBundleId:app[@"bundleId"] name:app[@"name"]] animated:YES];
}

@end
