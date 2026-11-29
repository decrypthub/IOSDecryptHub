#import <Foundation/Foundation.h>
// OS sandbox transport adapter, not a second API or an authorization source.
// Called on the daemon state queue; only root-owned links to its authenticated AF_UNIX listener are published.
void IDHRefreshContainerTransport(NSArray<NSString *> *enabledBundles);
