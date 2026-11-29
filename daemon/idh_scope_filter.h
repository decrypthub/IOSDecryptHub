#import <Foundation/Foundation.h>
extern NSString *const IDHScopeDisabledBundleSentinel;
NSData *IDHScopeFilterData(NSArray *scope, NSError **error);
NSDictionary *IDHScopeFilterUpdate(NSString *prefsPath, NSString *bootstrap, NSString *stateDirectory, NSArray *add, NSArray *remove);
NSDictionary *IDHScopeFilterReconcile(NSString *prefsPath, NSString *bootstrap, NSString *stateDirectory);
