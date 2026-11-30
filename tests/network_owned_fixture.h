#import <Foundation/Foundation.h>
// Call on a background queue INSIDE the authorized normal Demo App. No Agent
// loading, IPC, shell, device access or permission changes are performed here.
FOUNDATION_EXPORT NSDictionary *IDHNetworkRunOwnedFixture(NSURL *baseURL);
