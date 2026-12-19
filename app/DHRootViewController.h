// DHRootViewController.h — 应用注入开关页：搜索、筛选与单应用注入许可控制

#import <UIKit/UIKit.h>

NS_ASSUME_NONNULL_BEGIN

/// 独立应用注入开关页：搜索、全部/已启用筛选、每行真实图标+状态+注入开关
@interface DHRootViewController : UITableViewController
- (void)selectEnabledFilter;
@end

NS_ASSUME_NONNULL_END
