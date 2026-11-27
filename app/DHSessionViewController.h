#import <UIKit/UIKit.h>

@interface DHSessionViewController : UITableViewController
@property (nonatomic, assign) BOOL historyOnly;
- (instancetype)initWithBundleId:(NSString *)bundleId name:(NSString *)name;
@end
