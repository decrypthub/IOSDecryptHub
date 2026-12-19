// DHManagerAppDelegate.m — 管理器 App 入口（无 storyboard / 无 scene，纯代码建窗，iOS 15+）

#import <UIKit/UIKit.h>
#import "DHDesignSystem.h"
#import "DHHomeViewController.h"
#import "DHRootViewController.h"
#import "DHStatusViewController.h"

@interface DHManagerAppDelegate : UIResponder <UIApplicationDelegate>
@property (nonatomic, strong) UIWindow *window;
@end

@implementation DHManagerAppDelegate

- (BOOL)application:(__unused UIApplication *)application
    didFinishLaunchingWithOptions:(__unused NSDictionary *)options {
    self.window = [[UIWindow alloc] initWithFrame:[UIScreen mainScreen].bounds];
    DHApplyGlobalAppearance(self.window);

    DHHomeViewController *home = [[DHHomeViewController alloc] init];
    home.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"首页"
                                                    image:[UIImage systemImageNamed:@"house"]
                                            selectedImage:[UIImage systemImageNamed:@"house.fill"]];
    home.tabBarItem.tag = 0;

    DHRootViewController *apps = [[DHRootViewController alloc] initWithStyle:UITableViewStyleInsetGrouped];
    apps.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"应用"
                                                    image:[UIImage systemImageNamed:@"square.grid.2x2"]
                                            selectedImage:[UIImage systemImageNamed:@"square.grid.2x2.fill"]];
    apps.tabBarItem.tag = 1;

    DHStatusViewController *status = [[DHStatusViewController alloc] init];
    status.tabBarItem = [[UITabBarItem alloc] initWithTitle:@"连接"
                                                      image:[UIImage systemImageNamed:@"antenna.radiowaves.left.and.right"]
                                              selectedImage:[UIImage systemImageNamed:@"antenna.radiowaves.left.and.right"]];
    status.tabBarItem.tag = 2;

    UINavigationController *homeNav = [[UINavigationController alloc] initWithRootViewController:home];
    UINavigationController *appsNav = [[UINavigationController alloc] initWithRootViewController:apps];
    UINavigationController *statusNav = [[UINavigationController alloc] initWithRootViewController:status];
    for (UINavigationController *nav in @[homeNav, appsNav, statusNav]) {
        nav.navigationBar.prefersLargeTitles = YES;
    }

    UITabBarController *tabs = [[UITabBarController alloc] init];
    tabs.viewControllers = @[homeNav, appsNav, statusNav];
    self.window.rootViewController = tabs;
    [self.window makeKeyAndVisible];
    return YES;
}

@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass([DHManagerAppDelegate class]));
    }
}
