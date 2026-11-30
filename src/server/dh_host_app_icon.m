#import "dh_host_app_icon.h"
#if __has_include(<UIKit/UIKit.h>)
#import <UIKit/UIKit.h>
NSData *dh_host_app_icon_png(void) {
    UIImage *icon = nil;
    NSBundle *mb = [NSBundle mainBundle];
    NSDictionary *icons = [mb objectForInfoDictionaryKey:@"CFBundleIcons"];
    NSArray *files = icons[@"CFBundlePrimaryIcon"][@"CFBundleIconFiles"];
    for (NSString *n in [files reverseObjectEnumerator]) {
        UIImage *i = [UIImage imageNamed:n];
        if (i) { icon = i; break; }
    }
    if (!icon) {
        for (NSString *n in @[@"AppIcon60x60", @"AppIcon", @"Icon-60", @"Icon", @"icon"]) {
            UIImage *i = [UIImage imageNamed:n];
            if (i) { icon = i; break; }
        }
    }
    if (!icon) return nil;
    NSData *png = UIImagePNGRepresentation(icon);
    if (!png || png.length > 200 * 1024) return nil;
    return png;
}
#else
NSData *dh_host_app_icon_png(void) { return nil; }
#endif
