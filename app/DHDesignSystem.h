// DHDesignSystem.h — IDH Manager 统一视觉语言（源自 decrypthub.cn 「续页 · Paper」+ 原生 iOS 质感）
//
// 原则：
// 1. 材质优先、克制留白：Light/Dark 动态色彩，纸面（Paper）承载内容，洗色（Wash）分区，细线（Rule）分隔。
// 2. 语义克制：品牌主墨色保持中性黑白，仅用低饱和高级语义色表达运行态（绿）、警告/驻留（琥珀）、危险/停止（绯红）、链接/动作（蓝）、局域网（青）。
// 3. 原生手感：支持动态字体缩放（Dynamic Type）、连续圆角（Continuous Corner）、微触觉反馈（Haptics）与非侵入式轻提示（Toast）。

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

#pragma mark - 语义色调

typedef NS_ENUM(NSInteger, DHStatusTone) {
    DHStatusToneNeutral = 0,   // 未运行 / 常规中性
    DHStatusTonePositive,      // 引擎已登记 / 服务可连接 / 当前版本
    DHStatusToneWarning,       // 已关闭但仍驻留 / 待确认 / 正在启动
    DHStatusToneDanger,        // 错误 / 端口占用 / 停止操作
    DHStatusToneInfo,          // 运行中未确认 / 链接与主操作
    DHStatusToneAqua,          // 局域网开放 / 活跃网络通道
};

#pragma mark - 动态颜色（Light / Dark 自适应）

/// 页面分组底色（Light: #F2F4F5 --wash / Dark: #111315 --paper）
UIColor *DHColorCanvas(void);
/// 卡片 / 单元格纸面（Light: #FFFFFF --paper / Dark: #181B1F）
UIColor *DHColorSurface(void);
/// 次级容器 / 胶囊 / 控件底色（Light: #ECEFF1 / Dark: #202427 --wash）
UIColor *DHColorWash(void);
/// 极细分割线 / 描边（Light: #E1E4E7 --rule / Dark: #30363B --rule）
UIColor *DHColorRule(void);
/// 表单/输入边框线（Light: #C8CDD2 --field-line / Dark: #4B5158 --field-line）
UIColor *DHColorFieldLine(void);

/// 主墨色（Light: #17191C --ink / Dark: #F1F3F5 --ink）
UIColor *DHColorInk(void);
/// 次级文字墨色（Light: #60656B --ink-soft / Dark: #A6ADB4 --ink-soft）
UIColor *DHColorInkSoft(void);
/// 弱提示墨色（Light: #8B9198 / Dark: #767E87）
UIColor *DHColorInkMuted(void);

/// 语义正色
UIColor *DHColorPositive(void);  // Light #147451 / Dark #4AC697
UIColor *DHColorDanger(void);    // Light #BD2531 / Dark #FA7983
UIColor *DHColorBlue(void);      // Light #2F67BC / Dark #76A4E8
UIColor *DHColorAmber(void);     // Light #996615 / Dark #E2AF4F
UIColor *DHColorAqua(void);      // Light #1D7C74 / Dark #63C2B8

/// 按语义获取前景色与柔和胶囊底色
UIColor *DHColorForTone(DHStatusTone tone);
UIColor *DHSoftFillForTone(DHStatusTone tone);
UIColor *DHSoftBorderForTone(DHStatusTone tone);

#pragma mark - 字体体系（支持 Dynamic Type）

UIFont *DHFontPageTitle(void);
UIFont *DHFontCardTitle(void);
UIFont *DHFontBody(void);
UIFont *DHFontBodyMedium(void);
UIFont *DHFontBodySemibold(void);
UIFont *DHFontSubheadline(void);
UIFont *DHFontCaption(void);
UIFont *DHFontCaptionMedium(void);
UIFont *DHFontSectionHeader(void);
UIFont *DHFontMetric(void);
UIFont *DHFontMonoBody(void);
UIFont *DHFontMonoCaption(void);

/// 1 物理像素线宽
CGFloat DHHairlineWidth(void);

#pragma mark - 全局外观与触觉

void DHApplyGlobalAppearance(UIWindow *window);
void DHConfigureTableView(UITableView *tableView);
void DHHapticSelection(void);
void DHHapticLight(void);
void DHHapticSuccess(void);
void DHHapticWarning(void);

/// 非阻塞式悬浮轻提示（替代普通复制/已完成场景的弹窗）
void DHShowToast(UIViewController *presenter, NSString *message, DHStatusTone tone);

#pragma mark - 复用基础组件

/// 纸面卡片容器：连续圆角 + 1px 动态描边（自动响应亮暗切换）
@interface DHPaperCardView : UIView
@property (nonatomic, assign) CGFloat cornerRadius;
@end

/// 可点击 Bento 大卡片：20pt 连续圆角 + 1px 描边 + 轻按弹性缩放（0.97）
@interface DHBentoCardControl : UIControl
@property (nonatomic, assign) CGFloat cornerRadius;
- (void)applyTintedTone:(DHStatusTone)tone tinted:(BOOL)tinted;
@end

/// 胶囊动作按钮（高对比黑白墨色 / 语义实心胶囊，带内置加载转圈）
@interface DHActionPillButton : UIControl
- (void)configureWithTitle:(NSString *)title symbol:(nullable NSString *)symbol tone:(DHStatusTone)tone solid:(BOOL)solid;
- (void)setLoading:(BOOL)loading;
@end

/// 首页大数字图形小格（大图标 + 等宽粗体数字 + 2-3字极简标签）
@interface DHStatTileView : UIView
- (void)configureWithSymbol:(NSString *)symbol value:(NSString *)value label:(NSString *)label tone:(DHStatusTone)tone;
@end

/// 语义状态胶囊：实心圆点（或 SF Symbol）+ 紧凑标签
@interface DHStatusPillView : UIView
- (void)configureWithText:(NSString *)text tone:(DHStatusTone)tone showDot:(BOOL)showDot;
- (void)configureWithText:(NSString *)text symbol:(nullable NSString *)symbolName tone:(DHStatusTone)tone;
@end

/// 圆角正方形图标徽章（用于设置项、连接方式、操作行）
@interface DHIconBadgeView : UIView
- (instancetype)initWithSymbol:(NSString *)symbolName tone:(DHStatusTone)tone size:(CGFloat)size;
- (void)updateSymbol:(NSString *)symbolName tone:(DHStatusTone)tone;
@end

/// 内联告警/错误横幅（数据读取失败时保留上次结果并温和提示）
@interface DHInlineNoticeView : UIView
- (void)configureWithMessage:(NSString *)message tone:(DHStatusTone)tone actionTitle:(nullable NSString *)actionTitle target:(nullable id)target action:(nullable SEL)action;
@end

/// 顶部多列数字遥测条（Tabular Figures + 细线分隔）
@interface DHMetricStripView : DHPaperCardView
- (void)configureWithItems:(NSArray<NSDictionary *> *)items;
// 每个 item: @{ @"value": @"3", @"label": @"已登记引擎", @"tone": @(DHStatusTonePositive) }
@end

/// 通用高级列表行：左侧图标徽章 + 标题/副标题 + 右侧可选状态胶囊 / 开关 / 加载指示 / 辅助文字
@interface DHSettingRowCell : UITableViewCell
@property (nonatomic, strong, readonly) DHIconBadgeView *iconBadge;
@property (nonatomic, strong, readonly) UILabel *titleLabel;
@property (nonatomic, strong, readonly) UILabel *subtitleLabel;
@property (nonatomic, strong, readonly) UILabel *trailingValueLabel;
@property (nonatomic, strong, readonly) DHStatusPillView *statusPill;
@property (nonatomic, strong, readonly) UISwitch *toggleSwitch;
@property (nonatomic, strong, readonly) UIActivityIndicatorView *spinner;
@property (nonatomic, strong, readonly) UIImageView *chevronView;

- (void)resetConfiguration;
- (void)configureWithSymbol:(nullable NSString *)symbol
                       tone:(DHStatusTone)tone
                      title:(NSString *)title
                   subtitle:(nullable NSString *)subtitle;
- (void)showChevron:(BOOL)show;
- (void)showTrailingValue:(nullable NSString *)text mono:(BOOL)mono color:(nullable UIColor *)color;
- (void)showStatusPill:(nullable NSString *)text tone:(DHStatusTone)tone showDot:(BOOL)showDot;
- (void)showSwitchOn:(BOOL)on enabled:(BOOL)enabled onTint:(nullable UIColor *)onTint accessibilityLabel:(NSString *)label target:(id)target action:(SEL)action;
- (void)showSpinner:(BOOL)spinning;
@end

NS_ASSUME_NONNULL_END
