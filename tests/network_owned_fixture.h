#import <Foundation/Foundation.h>
// Call on a background queue INSIDE the authorized normal Demo App. No Agent
// loading, IPC, shell, device access or permission changes are performed here.
FOUNDATION_EXPORT NSDictionary *IDHNetworkRunOwnedFixture(NSURL *baseURL);

// Test-only short-RPC entry: starts on a utility queue and returns immediately.
// Load this helper only in the explicitly authorized normal owned fixture App.
// No automatic invocation, Agent loading, sandbox changes or UI access occurs.
@interface IDHNetworkOwnedFixture : NSObject
+ (NSString *)startFixture:(NSString *)baseURL;
+ (NSString *)fixtureResult;
+ (NSData *)fixtureResultData;
@end
