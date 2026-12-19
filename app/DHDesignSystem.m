// DHDesignSystem.m — IDH Manager 统一视觉语言实现（「续页 · Paper」+ iOS 原生质感）

#import "DHDesignSystem.h"
#import <QuartzCore/QuartzCore.h>

#pragma mark - 色彩辅助

static UIColor *dh_hex(uint32_t rgb, CGFloat alpha) {
    CGFloat r = ((rgb >> 16) & 0xFF) / 255.0;
    CGFloat g = ((rgb >> 8) & 0xFF) / 255.0;
    CGFloat b = (rgb & 0xFF) / 255.0;
    return [UIColor colorWithRed:r green:g blue:b alpha:alpha];
}

static UIColor *dh_dyn(uint32_t lightHex, CGFloat lightAlpha, uint32_t darkHex, CGFloat darkAlpha) {
    return [UIColor colorWithDynamicProvider:^UIColor *(UITraitCollection *traits) {
        if (traits.userInterfaceStyle == UIUserInterfaceStyleDark) {
            return dh_hex(darkHex, darkAlpha);
        }
        return dh_hex(lightHex, lightAlpha);
    }];
}

UIColor *DHColorCanvas(void)    { return dh_dyn(0xF2F4F5, 1.0, 0x111315, 1.0); }
UIColor *DHColorSurface(void)   { return dh_dyn(0xFFFFFF, 1.0, 0x181B1F, 1.0); }
UIColor *DHColorWash(void)      { return dh_dyn(0xECEFF1, 1.0, 0x202427, 1.0); }
UIColor *DHColorRule(void)      { return dh_dyn(0xE1E4E7, 1.0, 0x30363B, 1.0); }
UIColor *DHColorFieldLine(void) { return dh_dyn(0xC8CDD2, 1.0, 0x4B5158, 1.0); }

UIColor *DHColorInk(void)       { return dh_dyn(0x17191C, 1.0, 0xF1F3F5, 1.0); }
UIColor *DHColorInkSoft(void)   { return dh_dyn(0x60656B, 1.0, 0xA6ADB4, 1.0); }
UIColor *DHColorInkMuted(void)  { return dh_dyn(0x8B9198, 1.0, 0x767E87, 1.0); }

UIColor *DHColorPositive(void)  { return dh_dyn(0x147451, 1.0, 0x4AC697, 1.0); }
UIColor *DHColorDanger(void)    { return dh_dyn(0xBD2531, 1.0, 0xFA7983, 1.0); }
UIColor *DHColorBlue(void)      { return dh_dyn(0x2F67BC, 1.0, 0x76A4E8, 1.0); }
UIColor *DHColorAmber(void)     { return dh_dyn(0x996615, 1.0, 0xE2AF4F, 1.0); }
UIColor *DHColorAqua(void)      { return dh_dyn(0x1D7C74, 1.0, 0x63C2B8, 1.0); }

UIColor *DHColorForTone(DHStatusTone tone) {
    switch (tone) {
        case DHStatusTonePositive: return DHColorPositive();
        case DHStatusToneWarning:  return DHColorAmber();
        case DHStatusToneDanger:   return DHColorDanger();
        case DHStatusToneInfo:     return DHColorBlue();
        case DHStatusToneAqua:     return DHColorAqua();
        case DHStatusToneNeutral:
        default:                   return DHColorInkSoft();
    }
}

UIColor *DHSoftFillForTone(DHStatusTone tone) {
    switch (tone) {
        case DHStatusTonePositive: return dh_dyn(0x147451, 0.10, 0x4AC697, 0.15);
        case DHStatusToneWarning:  return dh_dyn(0x996615, 0.11, 0xE2AF4F, 0.16);
        case DHStatusToneDanger:   return dh_dyn(0xBD2531, 0.10, 0xFA7983, 0.15);
        case DHStatusToneInfo:     return dh_dyn(0x2F67BC, 0.10, 0x76A4E8, 0.15);
        case DHStatusToneAqua:     return dh_dyn(0x1D7C74, 0.10, 0x63C2B8, 0.15);
        case DHStatusToneNeutral:
        default:                   return DHColorWash();
    }
}

UIColor *DHSoftBorderForTone(DHStatusTone tone) {
    switch (tone) {
        case DHStatusTonePositive: return dh_dyn(0x147451, 0.22, 0x4AC697, 0.28);
        case DHStatusToneWarning:  return dh_dyn(0x996615, 0.24, 0xE2AF4F, 0.30);
        case DHStatusToneDanger:   return dh_dyn(0xBD2531, 0.22, 0xFA7983, 0.28);
        case DHStatusToneInfo:     return dh_dyn(0x2F67BC, 0.22, 0x76A4E8, 0.28);
        case DHStatusToneAqua:     return dh_dyn(0x1D7C74, 0.22, 0x63C2B8, 0.28);
        case DHStatusToneNeutral:
        default:                   return DHColorRule();
    }
}

#pragma mark - 字体体系

static UIFont *dh_scaled_font(UIFont *base, UIFontTextStyle style) {
    return [[UIFontMetrics metricsForTextStyle:style] scaledFontForFont:base];
}

UIFont *DHFontPageTitle(void) {
    return dh_scaled_font([UIFont systemFontOfSize:22 weight:UIFontWeightSemibold], UIFontTextStyleTitle2);
}

UIFont *DHFontCardTitle(void) {
    return dh_scaled_font([UIFont systemFontOfSize:17 weight:UIFontWeightSemibold], UIFontTextStyleHeadline);
}

UIFont *DHFontBody(void) {
    return dh_scaled_font([UIFont systemFontOfSize:15.5 weight:UIFontWeightRegular], UIFontTextStyleBody);
}

UIFont *DHFontBodyMedium(void) {
    return dh_scaled_font([UIFont systemFontOfSize:15.5 weight:UIFontWeightMedium], UIFontTextStyleBody);
}

UIFont *DHFontBodySemibold(void) {
    return dh_scaled_font([UIFont systemFontOfSize:16 weight:UIFontWeightSemibold], UIFontTextStyleBody);
}

UIFont *DHFontSubheadline(void) {
    return dh_scaled_font([UIFont systemFontOfSize:13.5 weight:UIFontWeightRegular], UIFontTextStyleSubheadline);
}

UIFont *DHFontCaption(void) {
    return dh_scaled_font([UIFont systemFontOfSize:12 weight:UIFontWeightRegular], UIFontTextStyleCaption1);
}

UIFont *DHFontCaptionMedium(void) {
    return dh_scaled_font([UIFont systemFontOfSize:12 weight:UIFontWeightMedium], UIFontTextStyleCaption1);
}

UIFont *DHFontSectionHeader(void) {
    return dh_scaled_font([UIFont systemFontOfSize:12.5 weight:UIFontWeightSemibold], UIFontTextStyleFootnote);
}

UIFont *DHFontMetric(void) {
    return dh_scaled_font([UIFont monospacedDigitSystemFontOfSize:21 weight:UIFontWeightSemibold], UIFontTextStyleTitle3);
}

UIFont *DHFontMonoBody(void) {
    return dh_scaled_font([UIFont monospacedSystemFontOfSize:13.5 weight:UIFontWeightMedium], UIFontTextStyleSubheadline);
}

UIFont *DHFontMonoCaption(void) {
    return dh_scaled_font([UIFont monospacedSystemFontOfSize:11.5 weight:UIFontWeightRegular], UIFontTextStyleCaption1);
}

CGFloat DHHairlineWidth(void) {
    CGFloat scale = UIScreen.mainScreen.scale;
    return scale > 0 ? (1.0 / scale) : 0.5;
}

#pragma mark - 全局外观与触觉

void DHApplyGlobalAppearance(UIWindow *window) {
    window.tintColor = DHColorBlue();
    window.backgroundColor = DHColorCanvas();

    UINavigationBarAppearance *navStandard = [[UINavigationBarAppearance alloc] init];
    [navStandard configureWithDefaultBackground];
    navStandard.backgroundColor = [DHColorSurface() colorWithAlphaComponent:0.92];
    navStandard.shadowColor = DHColorRule();
    navStandard.titleTextAttributes = @{
        NSForegroundColorAttributeName: DHColorInk(),
        NSFontAttributeName: [UIFont systemFontOfSize:17 weight:UIFontWeightSemibold],
    };
    navStandard.largeTitleTextAttributes = @{
        NSForegroundColorAttributeName: DHColorInk(),
    };

    UINavigationBarAppearance *navScrollEdge = [[UINavigationBarAppearance alloc] init];
    [navScrollEdge configureWithTransparentBackground];
    navScrollEdge.backgroundColor = DHColorCanvas();
    navScrollEdge.shadowColor = UIColor.clearColor;
    navScrollEdge.titleTextAttributes = navStandard.titleTextAttributes;
    navScrollEdge.largeTitleTextAttributes = navStandard.largeTitleTextAttributes;

    UINavigationBar *navProxy = [UINavigationBar appearance];
    navProxy.standardAppearance = navStandard;
    navProxy.compactAppearance = navStandard;
    navProxy.scrollEdgeAppearance = navScrollEdge;
    navProxy.tintColor = DHColorBlue();

    UITabBarAppearance *tabAppearance = [[UITabBarAppearance alloc] init];
    [tabAppearance configureWithDefaultBackground];
    tabAppearance.backgroundColor = [DHColorSurface() colorWithAlphaComponent:0.94];
    tabAppearance.shadowColor = DHColorRule();

    NSDictionary *normalAttrs = @{
        NSForegroundColorAttributeName: DHColorInkMuted(),
        NSFontAttributeName: [UIFont systemFontOfSize:10.5 weight:UIFontWeightMedium],
    };
    NSDictionary *selectedAttrs = @{
        NSForegroundColorAttributeName: DHColorInk(),
        NSFontAttributeName: [UIFont systemFontOfSize:10.5 weight:UIFontWeightSemibold],
    };
    for (UITabBarItemAppearance *itemApp in @[tabAppearance.stackedLayoutAppearance,
                                               tabAppearance.inlineLayoutAppearance,
                                               tabAppearance.compactInlineLayoutAppearance]) {
        itemApp.normal.iconColor = DHColorInkMuted();
        itemApp.normal.titleTextAttributes = normalAttrs;
        itemApp.selected.iconColor = DHColorInk();
        itemApp.selected.titleTextAttributes = selectedAttrs;
    }

    UITabBar *tabProxy = [UITabBar appearance];
    tabProxy.standardAppearance = tabAppearance;
    tabProxy.scrollEdgeAppearance = tabAppearance;
    tabProxy.tintColor = DHColorInk();
    tabProxy.unselectedItemTintColor = DHColorInkMuted();

    UISearchBar *searchProxy = [UISearchBar appearance];
    searchProxy.tintColor = DHColorBlue();
}

void DHConfigureTableView(UITableView *tableView) {
    tableView.backgroundColor = DHColorCanvas();
    tableView.separatorColor = DHColorRule();
    tableView.cellLayoutMarginsFollowReadableWidth = YES;
    tableView.sectionHeaderTopPadding = 14;
}

void DHHapticSelection(void) {
    UISelectionFeedbackGenerator *gen = [[UISelectionFeedbackGenerator alloc] init];
    [gen selectionChanged];
}

void DHHapticLight(void) {
    UIImpactFeedbackGenerator *gen = [[UIImpactFeedbackGenerator alloc] initWithStyle:UIImpactFeedbackStyleLight];
    [gen impactOccurred];
}

void DHHapticSuccess(void) {
    UINotificationFeedbackGenerator *gen = [[UINotificationFeedbackGenerator alloc] init];
    [gen notificationOccurred:UINotificationFeedbackTypeSuccess];
}

void DHHapticWarning(void) {
    UINotificationFeedbackGenerator *gen = [[UINotificationFeedbackGenerator alloc] init];
    [gen notificationOccurred:UINotificationFeedbackTypeWarning];
}

#pragma mark - Toast 轻提示

static NSInteger const kDHToastViewTag = 98421;

void DHShowToast(UIViewController *presenter, NSString *message, DHStatusTone tone) {
    if (!message.length) return;
    UIWindow *window = presenter.view.window;
    if (!window) {
        for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
            if ([scene isKindOfClass:UIWindowScene.class]) {
                for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                    if (w.isKeyWindow) { window = w; break; }
                }
            }
            if (window) break;
        }
    }
    if (!window) return;

    UIView *existing = [window viewWithTag:kDHToastViewTag];
    [existing removeFromSuperview];

    UIView *container = [[UIView alloc] init];
    container.tag = kDHToastViewTag;
    container.translatesAutoresizingMaskIntoConstraints = NO;
    container.backgroundColor = DHColorInk();
    container.layer.cornerRadius = 20;
    container.layer.cornerCurve = kCACornerCurveContinuous;
    container.layer.shadowColor = UIColor.blackColor.CGColor;
    container.layer.shadowOpacity = 0.16;
    container.layer.shadowRadius = 14;
    container.layer.shadowOffset = CGSizeMake(0, 6);
    container.alpha = 0;
    container.transform = CGAffineTransformMakeTranslation(0, 12);

    UIView *dot = [[UIView alloc] init];
    dot.translatesAutoresizingMaskIntoConstraints = NO;
    dot.backgroundColor = (tone == DHStatusToneNeutral) ? DHColorSurface() : DHColorForTone(tone);
    dot.layer.cornerRadius = 3.5;

    UILabel *label = [[UILabel alloc] init];
    label.translatesAutoresizingMaskIntoConstraints = NO;
    label.text = message;
    label.font = DHFontSubheadline();
    label.textColor = DHColorSurface();
    label.numberOfLines = 2;
    label.adjustsFontForContentSizeCategory = YES;

    [container addSubview:dot];
    [container addSubview:label];
    [window addSubview:container];

    [NSLayoutConstraint activateConstraints:@[
        [dot.widthAnchor constraintEqualToConstant:7],
        [dot.heightAnchor constraintEqualToConstant:7],
        [dot.leadingAnchor constraintEqualToAnchor:container.leadingAnchor constant:16],
        [dot.centerYAnchor constraintEqualToAnchor:container.centerYAnchor],

        [label.leadingAnchor constraintEqualToAnchor:dot.trailingAnchor constant:9],
        [label.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-16],
        [label.topAnchor constraintEqualToAnchor:container.topAnchor constant:11],
        [label.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-11],

        [container.centerXAnchor constraintEqualToAnchor:window.centerXAnchor],
        [container.leadingAnchor constraintGreaterThanOrEqualToAnchor:window.safeAreaLayoutGuide.leadingAnchor constant:24],
        [container.trailingAnchor constraintLessThanOrEqualToAnchor:window.safeAreaLayoutGuide.trailingAnchor constant:-24],
        [container.bottomAnchor constraintEqualToAnchor:window.safeAreaLayoutGuide.bottomAnchor constant:-68],
    ]];

    UIAccessibilityPostNotification(UIAccessibilityAnnouncementNotification, message);

    [UIView animateWithDuration:0.24 delay:0 usingSpringWithDamping:0.86 initialSpringVelocity:0.4 options:UIViewAnimationOptionCurveEaseOut animations:^{
        container.alpha = 1;
        container.transform = CGAffineTransformIdentity;
    } completion:nil];

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(1.85 * NSEC_PER_SEC)), dispatch_get_main_queue(), ^{
        if (container.superview != window) return;
        [UIView animateWithDuration:0.20 animations:^{
            container.alpha = 0;
            container.transform = CGAffineTransformMakeTranslation(0, 8);
        } completion:^(__unused BOOL finished) {
            [container removeFromSuperview];
        }];
    });
}

#pragma mark - DHPaperCardView

@implementation DHPaperCardView

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        _cornerRadius = 14;
        self.backgroundColor = DHColorSurface();
        self.layer.cornerRadius = _cornerRadius;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.layer.borderWidth = DHHairlineWidth();
        [self updateDynamicBorders];
    }
    return self;
}

- (void)setCornerRadius:(CGFloat)cornerRadius {
    _cornerRadius = cornerRadius;
    self.layer.cornerRadius = cornerRadius;
}

- (void)updateDynamicBorders {
    self.layer.borderColor = [DHColorRule() resolvedColorWithTraitCollection:self.traitCollection].CGColor;
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection]) {
        [self updateDynamicBorders];
    }
}

@end

#pragma mark - DHBentoCardControl

@implementation DHBentoCardControl {
    DHStatusTone _tone;
    BOOL _tinted;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        _cornerRadius = 20;
        self.backgroundColor = DHColorSurface();
        self.layer.cornerRadius = _cornerRadius;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.layer.borderWidth = DHHairlineWidth();
        [self updateDynamicBorders];
    }
    return self;
}

- (void)setCornerRadius:(CGFloat)cornerRadius {
    _cornerRadius = cornerRadius;
    self.layer.cornerRadius = cornerRadius;
}

- (void)applyTintedTone:(DHStatusTone)tone tinted:(BOOL)tinted {
    _tone = tone;
    _tinted = tinted;
    self.backgroundColor = tinted ? DHSoftFillForTone(tone) : DHColorSurface();
    [self updateDynamicBorders];
}

- (void)updateDynamicBorders {
    UIColor *border = _tinted ? DHSoftBorderForTone(_tone) : DHColorRule();
    self.layer.borderColor = [border resolvedColorWithTraitCollection:self.traitCollection].CGColor;
}

- (void)setHighlighted:(BOOL)highlighted {
    [super setHighlighted:highlighted];
    if (!self.enabled) return;
    [UIView animateWithDuration:0.16 delay:0 usingSpringWithDamping:0.85 initialSpringVelocity:0.4 options:UIViewAnimationOptionAllowUserInteraction | UIViewAnimationOptionBeginFromCurrentState animations:^{
        self.transform = highlighted ? CGAffineTransformMakeScale(0.972, 0.972) : CGAffineTransformIdentity;
        self.alpha = highlighted ? 0.92 : 1.0;
    } completion:nil];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection]) {
        [self updateDynamicBorders];
    }
}

@end

#pragma mark - DHActionPillButton

@implementation DHActionPillButton {
    UIImageView *_iconView;
    UILabel *_titleLabel;
    UIActivityIndicatorView *_spinner;
    DHStatusTone _tone;
    BOOL _solid;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.layer.cornerRadius = 17;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.layer.borderWidth = DHHairlineWidth();

        _iconView = [[UIImageView alloc] init];
        _iconView.contentMode = UIViewContentModeScaleAspectFit;
        _iconView.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:12 weight:UIImageSymbolWeightSemibold];
        _iconView.hidden = YES;

        _titleLabel = [[UILabel alloc] init];
        _titleLabel.font = DHFontSubheadline();
        _titleLabel.adjustsFontForContentSizeCategory = YES;
        _titleLabel.numberOfLines = 1;
        [_titleLabel setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [_titleLabel setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        _spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
        _spinner.hidesWhenStopped = YES;
        _spinner.hidden = YES;
        _spinner.transform = CGAffineTransformMakeScale(0.75, 0.75);

        UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[_spinner, _iconView, _titleLabel]];
        stack.axis = UILayoutConstraintAxisHorizontal;
        stack.alignment = UIStackViewAlignmentCenter;
        stack.spacing = 5;
        stack.userInteractionEnabled = NO;
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        [self addSubview:stack];

        [NSLayoutConstraint activateConstraints:@[
            [self.heightAnchor constraintGreaterThanOrEqualToConstant:34],
            [stack.topAnchor constraintEqualToAnchor:self.topAnchor constant:7],
            [stack.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-7],
            [stack.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:14],
            [stack.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-14],
        ]];
        [self setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    }
    return self;
}

- (void)configureWithTitle:(NSString *)title symbol:(nullable NSString *)symbol tone:(DHStatusTone)tone solid:(BOOL)solid {
    _tone = tone;
    _solid = solid;
    _titleLabel.text = title;
    _iconView.hidden = (symbol.length == 0);
    _iconView.image = symbol.length ? [UIImage systemImageNamed:symbol] : nil;

    if (solid) {
        UIColor *bg = (tone == DHStatusToneNeutral) ? DHColorInk() : DHColorForTone(tone);
        UIColor *fg = (tone == DHStatusToneNeutral) ? DHColorSurface() : UIColor.whiteColor;
        self.backgroundColor = bg;
        self.layer.borderColor = UIColor.clearColor.CGColor;
        _titleLabel.textColor = fg;
        _iconView.tintColor = fg;
        _spinner.color = fg;
    } else {
        UIColor *fg = (tone == DHStatusToneNeutral) ? DHColorInk() : DHColorForTone(tone);
        self.backgroundColor = DHSoftFillForTone(tone);
        self.layer.borderColor = [DHSoftBorderForTone(tone) resolvedColorWithTraitCollection:self.traitCollection].CGColor;
        _titleLabel.textColor = fg;
        _iconView.tintColor = fg;
        _spinner.color = fg;
    }
}

- (void)setLoading:(BOOL)loading {
    self.enabled = !loading;
    _spinner.hidden = !loading;
    if (loading) {
        [_spinner startAnimating];
        _iconView.hidden = YES;
    } else {
        [_spinner stopAnimating];
        _iconView.hidden = (_iconView.image == nil);
    }
}

- (void)setHighlighted:(BOOL)highlighted {
    [super setHighlighted:highlighted];
    if (!self.enabled) return;
    [UIView animateWithDuration:0.12 animations:^{
        self.transform = highlighted ? CGAffineTransformMakeScale(0.95, 0.95) : CGAffineTransformIdentity;
        self.alpha = highlighted ? 0.85 : 1.0;
    }];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection] && !_solid) {
        self.layer.borderColor = [DHSoftBorderForTone(_tone) resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    }
}

@end

#pragma mark - DHStatTileView

@implementation DHStatTileView {
    UIImageView *_icon;
    UILabel *_valueLabel;
    UILabel *_captionLabel;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = DHColorWash();
        self.layer.cornerRadius = 14;
        self.layer.cornerCurve = kCACornerCurveContinuous;

        _icon = [[UIImageView alloc] init];
        _icon.contentMode = UIViewContentModeScaleAspectFit;
        _icon.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:15 weight:UIImageSymbolWeightSemibold];

        _valueLabel = [[UILabel alloc] init];
        _valueLabel.font = [[UIFontMetrics metricsForTextStyle:UIFontTextStyleTitle2]
            scaledFontForFont:[UIFont monospacedDigitSystemFontOfSize:24 weight:UIFontWeightBold]];
        _valueLabel.adjustsFontForContentSizeCategory = YES;
        _valueLabel.adjustsFontSizeToFitWidth = YES;
        _valueLabel.minimumScaleFactor = 0.7;

        _captionLabel = [[UILabel alloc] init];
        _captionLabel.font = DHFontCaptionMedium();
        _captionLabel.textColor = DHColorInkSoft();
        _captionLabel.adjustsFontForContentSizeCategory = YES;

        UIStackView *top = [[UIStackView alloc] initWithArrangedSubviews:@[_icon, [UIView new]]];
        top.axis = UILayoutConstraintAxisHorizontal;
        top.alignment = UIStackViewAlignmentCenter;

        UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[top, _valueLabel, _captionLabel]];
        stack.axis = UILayoutConstraintAxisVertical;
        stack.spacing = 4;
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        [self addSubview:stack];

        [NSLayoutConstraint activateConstraints:@[
            [stack.topAnchor constraintEqualToAnchor:self.topAnchor constant:12],
            [stack.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-12],
            [stack.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
            [stack.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-12],
        ]];
    }
    return self;
}

- (void)configureWithSymbol:(NSString *)symbol value:(NSString *)value label:(NSString *)label tone:(DHStatusTone)tone {
    UIColor *accent = (tone == DHStatusToneNeutral) ? DHColorInkSoft() : DHColorForTone(tone);
    _icon.image = [UIImage systemImageNamed:symbol];
    _icon.tintColor = accent;
    _valueLabel.text = value;
    _valueLabel.textColor = (tone == DHStatusToneNeutral) ? DHColorInk() : accent;
    _captionLabel.text = label;
}

@end

#pragma mark - DHStatusPillView

@implementation DHStatusPillView {
    UIView *_dot;
    UIImageView *_iconView;
    UILabel *_label;
    UIStackView *_stack;
    DHStatusTone _tone;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.layer.cornerRadius = 10;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.layer.borderWidth = DHHairlineWidth();

        _dot = [[UIView alloc] init];
        _dot.translatesAutoresizingMaskIntoConstraints = NO;
        _dot.layer.cornerRadius = 3;
        [NSLayoutConstraint activateConstraints:@[
            [_dot.widthAnchor constraintEqualToConstant:6],
            [_dot.heightAnchor constraintEqualToConstant:6],
        ]];

        _iconView = [[UIImageView alloc] init];
        _iconView.translatesAutoresizingMaskIntoConstraints = NO;
        _iconView.contentMode = UIViewContentModeScaleAspectFit;
        _iconView.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:10.5 weight:UIImageSymbolWeightSemibold];
        _iconView.hidden = YES;

        _label = [[UILabel alloc] init];
        _label.font = DHFontCaptionMedium();
        _label.adjustsFontForContentSizeCategory = YES;
        _label.numberOfLines = 1;
        [_label setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [_label setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        _stack = [[UIStackView alloc] initWithArrangedSubviews:@[_dot, _iconView, _label]];
        _stack.axis = UILayoutConstraintAxisHorizontal;
        _stack.alignment = UIStackViewAlignmentCenter;
        _stack.spacing = 5;
        _stack.translatesAutoresizingMaskIntoConstraints = NO;
        [self addSubview:_stack];

        [NSLayoutConstraint activateConstraints:@[
            [_stack.topAnchor constraintEqualToAnchor:self.topAnchor constant:3.5],
            [_stack.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-3.5],
            [_stack.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:8],
            [_stack.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-8],
        ]];
        [self setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
    }
    return self;
}

- (void)applyTone:(DHStatusTone)tone {
    _tone = tone;
    UIColor *fg = DHColorForTone(tone);
    self.backgroundColor = DHSoftFillForTone(tone);
    self.layer.borderColor = [DHSoftBorderForTone(tone) resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    _dot.backgroundColor = fg;
    _iconView.tintColor = fg;
    _label.textColor = fg;
}

- (void)configureWithText:(NSString *)text tone:(DHStatusTone)tone showDot:(BOOL)showDot {
    _dot.hidden = !showDot;
    _iconView.hidden = YES;
    _label.text = text;
    [self applyTone:tone];
}

- (void)configureWithText:(NSString *)text symbol:(nullable NSString *)symbolName tone:(DHStatusTone)tone {
    _dot.hidden = YES;
    _iconView.hidden = (symbolName.length == 0);
    _iconView.image = symbolName.length ? [UIImage systemImageNamed:symbolName] : nil;
    _label.text = text;
    [self applyTone:tone];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection]) {
        self.layer.borderColor = [DHSoftBorderForTone(_tone) resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    }
}

@end

#pragma mark - DHIconBadgeView

@implementation DHIconBadgeView {
    UIImageView *_imageView;
    DHStatusTone _tone;
    CGFloat _size;
}

- (instancetype)initWithSymbol:(NSString *)symbolName tone:(DHStatusTone)tone size:(CGFloat)size {
    if ((self = [super initWithFrame:CGRectZero])) {
        _size = size > 0 ? size : 32;
        self.translatesAutoresizingMaskIntoConstraints = NO;
        self.layer.cornerRadius = round(_size * 0.28);
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.layer.borderWidth = DHHairlineWidth();

        _imageView = [[UIImageView alloc] init];
        _imageView.translatesAutoresizingMaskIntoConstraints = NO;
        _imageView.contentMode = UIViewContentModeScaleAspectFit;
        _imageView.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:_size * 0.46 weight:UIImageSymbolWeightMedium];
        [self addSubview:_imageView];

        [NSLayoutConstraint activateConstraints:@[
            [self.widthAnchor constraintEqualToConstant:_size],
            [self.heightAnchor constraintEqualToConstant:_size],
            [_imageView.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [_imageView.centerYAnchor constraintEqualToAnchor:self.centerYAnchor],
        ]];

        [self updateSymbol:symbolName tone:tone];
    }
    return self;
}

- (void)updateSymbol:(NSString *)symbolName tone:(DHStatusTone)tone {
    _tone = tone;
    _imageView.image = symbolName.length ? [UIImage systemImageNamed:symbolName] : nil;
    _imageView.tintColor = (tone == DHStatusToneNeutral) ? DHColorInk() : DHColorForTone(tone);
    self.backgroundColor = DHSoftFillForTone(tone);
    self.layer.borderColor = [DHSoftBorderForTone(tone) resolvedColorWithTraitCollection:self.traitCollection].CGColor;
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection]) {
        self.layer.borderColor = [DHSoftBorderForTone(_tone) resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    }
}

@end

#pragma mark - DHInlineNoticeView

@implementation DHInlineNoticeView {
    UIImageView *_icon;
    UILabel *_label;
    UIButton *_actionBtn;
    DHStatusTone _tone;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.layer.cornerRadius = 11;
        self.layer.cornerCurve = kCACornerCurveContinuous;
        self.layer.borderWidth = DHHairlineWidth();

        _icon = [[UIImageView alloc] init];
        _icon.translatesAutoresizingMaskIntoConstraints = NO;
        _icon.contentMode = UIViewContentModeScaleAspectFit;
        _icon.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:14 weight:UIImageSymbolWeightSemibold];
        [_icon setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        _label = [[UILabel alloc] init];
        _label.translatesAutoresizingMaskIntoConstraints = NO;
        _label.font = DHFontCaptionMedium();
        _label.adjustsFontForContentSizeCategory = YES;
        _label.numberOfLines = 0;

        _actionBtn = [UIButton buttonWithType:UIButtonTypeSystem];
        _actionBtn.translatesAutoresizingMaskIntoConstraints = NO;
        _actionBtn.titleLabel.font = DHFontCaptionMedium();
        _actionBtn.titleLabel.adjustsFontForContentSizeCategory = YES;
        [_actionBtn setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [_actionBtn setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[_icon, _label, _actionBtn]];
        stack.axis = UILayoutConstraintAxisHorizontal;
        stack.alignment = UIStackViewAlignmentCenter;
        stack.spacing = 8;
        stack.translatesAutoresizingMaskIntoConstraints = NO;
        [self addSubview:stack];

        [NSLayoutConstraint activateConstraints:@[
            [stack.topAnchor constraintEqualToAnchor:self.topAnchor constant:10],
            [stack.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-10],
            [stack.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:12],
            [stack.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-12],
        ]];
    }
    return self;
}

- (void)configureWithMessage:(NSString *)message tone:(DHStatusTone)tone actionTitle:(nullable NSString *)actionTitle target:(nullable id)target action:(nullable SEL)action {
    _tone = tone;
    UIColor *fg = DHColorForTone(tone);
    self.backgroundColor = DHSoftFillForTone(tone);
    self.layer.borderColor = [DHSoftBorderForTone(tone) resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    _icon.image = [UIImage systemImageNamed:(tone == DHStatusToneDanger ? @"exclamationmark.octagon.fill" : @"exclamationmark.triangle.fill")];
    _icon.tintColor = fg;
    _label.text = message;
    _label.textColor = fg;

    [_actionBtn removeTarget:nil action:NULL forControlEvents:UIControlEventAllEvents];
    if (actionTitle.length && target && action) {
        _actionBtn.hidden = NO;
        [_actionBtn setTitle:actionTitle forState:UIControlStateNormal];
        _actionBtn.tintColor = fg;
        [_actionBtn addTarget:target action:action forControlEvents:UIControlEventTouchUpInside];
    } else {
        _actionBtn.hidden = YES;
    }
}

- (void)traitCollectionDidChange:(UITraitCollection *)previousTraitCollection {
    [super traitCollectionDidChange:previousTraitCollection];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previousTraitCollection]) {
        self.layer.borderColor = [DHSoftBorderForTone(_tone) resolvedColorWithTraitCollection:self.traitCollection].CGColor;
    }
}

@end

#pragma mark - DHMetricStripView

@implementation DHMetricStripView {
    UIStackView *_stack;
    NSMutableArray<UIView *> *_dividers;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        _dividers = [NSMutableArray array];
        _stack = [[UIStackView alloc] init];
        _stack.axis = UILayoutConstraintAxisHorizontal;
        _stack.alignment = UIStackViewAlignmentFill;
        _stack.distribution = UIStackViewDistributionFillEqually;
        _stack.translatesAutoresizingMaskIntoConstraints = NO;
        [self addSubview:_stack];

        [NSLayoutConstraint activateConstraints:@[
            [_stack.topAnchor constraintEqualToAnchor:self.topAnchor constant:12],
            [_stack.bottomAnchor constraintEqualToAnchor:self.bottomAnchor constant:-12],
            [_stack.leadingAnchor constraintEqualToAnchor:self.leadingAnchor constant:4],
            [_stack.trailingAnchor constraintEqualToAnchor:self.trailingAnchor constant:-4],
        ]];
    }
    return self;
}

- (void)configureWithItems:(NSArray<NSDictionary *> *)items {
    for (UIView *sub in _stack.arrangedSubviews) {
        [_stack removeArrangedSubview:sub];
        [sub removeFromSuperview];
    }
    for (UIView *div in _dividers) [div removeFromSuperview];
    [_dividers removeAllObjects];

    NSUInteger count = items.count;
    for (NSUInteger i = 0; i < count; i++) {
        NSDictionary *item = items[i];
        NSString *value = [item[@"value"] isKindOfClass:NSString.class] ? item[@"value"] : @"—";
        NSString *label = [item[@"label"] isKindOfClass:NSString.class] ? item[@"label"] : @"";
        DHStatusTone tone = [item[@"tone"] integerValue];
        BOOL mono = [item[@"mono"] boolValue];

        UIView *col = [[UIView alloc] init];
        col.translatesAutoresizingMaskIntoConstraints = NO;

        UILabel *valLabel = [[UILabel alloc] init];
        valLabel.translatesAutoresizingMaskIntoConstraints = NO;
        valLabel.text = value;
        valLabel.font = mono ? DHFontMonoBody() : DHFontMetric();
        valLabel.textColor = (tone == DHStatusToneNeutral) ? DHColorInk() : DHColorForTone(tone);
        valLabel.textAlignment = NSTextAlignmentCenter;
        valLabel.adjustsFontForContentSizeCategory = YES;
        valLabel.adjustsFontSizeToFitWidth = YES;
        valLabel.minimumScaleFactor = 0.72;

        UILabel *capLabel = [[UILabel alloc] init];
        capLabel.translatesAutoresizingMaskIntoConstraints = NO;
        capLabel.text = label;
        capLabel.font = DHFontCaption();
        capLabel.textColor = DHColorInkSoft();
        capLabel.textAlignment = NSTextAlignmentCenter;
        capLabel.adjustsFontForContentSizeCategory = YES;
        capLabel.numberOfLines = 1;
        capLabel.adjustsFontSizeToFitWidth = YES;
        capLabel.minimumScaleFactor = 0.8;

        UIStackView *v = [[UIStackView alloc] initWithArrangedSubviews:@[valLabel, capLabel]];
        v.axis = UILayoutConstraintAxisVertical;
        v.alignment = UIStackViewAlignmentCenter;
        v.spacing = 3;
        v.translatesAutoresizingMaskIntoConstraints = NO;
        [col addSubview:v];

        [NSLayoutConstraint activateConstraints:@[
            [v.topAnchor constraintEqualToAnchor:col.topAnchor],
            [v.bottomAnchor constraintEqualToAnchor:col.bottomAnchor],
            [v.leadingAnchor constraintEqualToAnchor:col.leadingAnchor constant:6],
            [v.trailingAnchor constraintEqualToAnchor:col.trailingAnchor constant:-6],
        ]];

        if (i > 0) {
            UIView *divider = [[UIView alloc] init];
            divider.translatesAutoresizingMaskIntoConstraints = NO;
            divider.backgroundColor = DHColorRule();
            [col addSubview:divider];
            [NSLayoutConstraint activateConstraints:@[
                [divider.leadingAnchor constraintEqualToAnchor:col.leadingAnchor],
                [divider.centerYAnchor constraintEqualToAnchor:col.centerYAnchor],
                [divider.heightAnchor constraintEqualToAnchor:col.heightAnchor multiplier:0.62],
                [divider.widthAnchor constraintEqualToConstant:DHHairlineWidth()],
            ]];
            [_dividers addObject:divider];
        }

        [_stack addArrangedSubview:col];
    }
}

@end

#pragma mark - DHSettingRowCell

@implementation DHSettingRowCell {
    UIStackView *_textStack;
    UIStackView *_trailingStack;
}

- (instancetype)initWithStyle:(UITableViewCellStyle)style reuseIdentifier:(nullable NSString *)reuseIdentifier {
    if ((self = [super initWithStyle:style reuseIdentifier:reuseIdentifier])) {
        self.backgroundColor = DHColorSurface();
        self.contentView.backgroundColor = UIColor.clearColor;

        UIView *selectedBg = [[UIView alloc] init];
        selectedBg.backgroundColor = DHColorWash();
        self.selectedBackgroundView = selectedBg;

        _iconBadge = [[DHIconBadgeView alloc] initWithSymbol:@"circle" tone:DHStatusToneNeutral size:32];

        _titleLabel = [[UILabel alloc] init];
        _titleLabel.font = DHFontBodyMedium();
        _titleLabel.textColor = DHColorInk();
        _titleLabel.adjustsFontForContentSizeCategory = YES;
        _titleLabel.numberOfLines = 0;

        _subtitleLabel = [[UILabel alloc] init];
        _subtitleLabel.font = DHFontCaption();
        _subtitleLabel.textColor = DHColorInkSoft();
        _subtitleLabel.adjustsFontForContentSizeCategory = YES;
        _subtitleLabel.numberOfLines = 0;
        _subtitleLabel.hidden = YES;

        _textStack = [[UIStackView alloc] initWithArrangedSubviews:@[_titleLabel, _subtitleLabel]];
        _textStack.axis = UILayoutConstraintAxisVertical;
        _textStack.spacing = 2.5;
        _textStack.translatesAutoresizingMaskIntoConstraints = NO;

        _trailingValueLabel = [[UILabel alloc] init];
        _trailingValueLabel.font = DHFontSubheadline();
        _trailingValueLabel.textColor = DHColorInkSoft();
        _trailingValueLabel.textAlignment = NSTextAlignmentRight;
        _trailingValueLabel.adjustsFontForContentSizeCategory = YES;
        _trailingValueLabel.hidden = YES;
        [_trailingValueLabel setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [_trailingValueLabel setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        _statusPill = [[DHStatusPillView alloc] init];
        _statusPill.hidden = YES;

        _spinner = [[UIActivityIndicatorView alloc] initWithActivityIndicatorStyle:UIActivityIndicatorViewStyleMedium];
        _spinner.hidesWhenStopped = YES;
        _spinner.hidden = YES;

        _toggleSwitch = [[UISwitch alloc] init];
        _toggleSwitch.hidden = YES;
        [_toggleSwitch setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];
        [_toggleSwitch setContentCompressionResistancePriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        _chevronView = [[UIImageView alloc] initWithImage:[UIImage systemImageNamed:@"chevron.right"]];
        _chevronView.tintColor = DHColorInkMuted();
        _chevronView.preferredSymbolConfiguration = [UIImageSymbolConfiguration configurationWithPointSize:12 weight:UIImageSymbolWeightSemibold];
        _chevronView.hidden = YES;
        [_chevronView setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        _trailingStack = [[UIStackView alloc] initWithArrangedSubviews:@[_trailingValueLabel, _statusPill, _spinner, _toggleSwitch, _chevronView]];
        _trailingStack.axis = UILayoutConstraintAxisHorizontal;
        _trailingStack.alignment = UIStackViewAlignmentCenter;
        _trailingStack.spacing = 8;
        _trailingStack.translatesAutoresizingMaskIntoConstraints = NO;
        [_trailingStack setContentHuggingPriority:UILayoutPriorityRequired forAxis:UILayoutConstraintAxisHorizontal];

        UIStackView *root = [[UIStackView alloc] initWithArrangedSubviews:@[_iconBadge, _textStack, _trailingStack]];
        root.axis = UILayoutConstraintAxisHorizontal;
        root.alignment = UIStackViewAlignmentCenter;
        root.spacing = 12;
        root.translatesAutoresizingMaskIntoConstraints = NO;
        [self.contentView addSubview:root];

        [NSLayoutConstraint activateConstraints:@[
            [root.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:11],
            [root.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-11],
            [root.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:16],
            [root.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-16],
            [self.contentView.heightAnchor constraintGreaterThanOrEqualToConstant:52],
        ]];
    }
    return self;
}

- (void)prepareForReuse {
    [super prepareForReuse];
    [self resetConfiguration];
}

- (void)resetConfiguration {
    self.selectionStyle = UITableViewCellSelectionStyleNone;
    self.accessoryType = UITableViewCellAccessoryNone;
    self.userInteractionEnabled = YES;
    _iconBadge.hidden = NO;
    _titleLabel.text = nil;
    _titleLabel.textColor = DHColorInk();
    _titleLabel.font = DHFontBodyMedium();
    _subtitleLabel.text = nil;
    _subtitleLabel.textColor = DHColorInkSoft();
    _subtitleLabel.font = DHFontCaption();
    _subtitleLabel.hidden = YES;
    _trailingValueLabel.text = nil;
    _trailingValueLabel.hidden = YES;
    _statusPill.hidden = YES;
    [_spinner stopAnimating];
    _spinner.hidden = YES;
    [_toggleSwitch removeTarget:nil action:NULL forControlEvents:UIControlEventAllEvents];
    _toggleSwitch.hidden = YES;
    _chevronView.hidden = YES;
}

- (void)configureWithSymbol:(nullable NSString *)symbol
                       tone:(DHStatusTone)tone
                      title:(NSString *)title
                   subtitle:(nullable NSString *)subtitle {
    [self resetConfiguration];
    if (symbol.length) {
        _iconBadge.hidden = NO;
        [_iconBadge updateSymbol:symbol tone:tone];
    } else {
        _iconBadge.hidden = YES;
    }
    _titleLabel.text = title;
    if (subtitle.length) {
        _subtitleLabel.text = subtitle;
        _subtitleLabel.hidden = NO;
    }
}

- (void)showChevron:(BOOL)show {
    _chevronView.hidden = !show;
}

- (void)showTrailingValue:(nullable NSString *)text mono:(BOOL)mono color:(nullable UIColor *)color {
    _trailingValueLabel.hidden = (text.length == 0);
    _trailingValueLabel.text = text;
    _trailingValueLabel.font = mono ? DHFontMonoCaption() : DHFontSubheadline();
    _trailingValueLabel.textColor = color ?: DHColorInkSoft();
}

- (void)showStatusPill:(nullable NSString *)text tone:(DHStatusTone)tone showDot:(BOOL)showDot {
    if (!text.length) {
        _statusPill.hidden = YES;
        return;
    }
    _statusPill.hidden = NO;
    [_statusPill configureWithText:text tone:tone showDot:showDot];
}

- (void)showSwitchOn:(BOOL)on enabled:(BOOL)enabled onTint:(nullable UIColor *)onTint accessibilityLabel:(NSString *)label target:(id)target action:(SEL)action {
    _toggleSwitch.hidden = NO;
    _toggleSwitch.on = on;
    _toggleSwitch.enabled = enabled;
    _toggleSwitch.onTintColor = onTint ?: DHColorPositive();
    _toggleSwitch.accessibilityLabel = label;
    [_toggleSwitch addTarget:target action:action forControlEvents:UIControlEventValueChanged];
}

- (void)showSpinner:(BOOL)spinning {
    _spinner.hidden = !spinning;
    if (spinning) [_spinner startAnimating];
    else [_spinner stopAnimating];
}

@end
