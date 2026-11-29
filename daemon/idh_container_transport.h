#import <Foundation/Foundation.h>
// Factory consumes every FD; all endpoints use the original authenticated local handler.
typedef dispatch_source_t (^IDHContainerListenerFactory)(int listener);
// Coalesced utility worker; verified root-owned directory/marker/dirFD stays authoritative.
void IDHConfigureContainerTransport(IDHContainerListenerFactory factory);
void IDHRefreshContainerTransport(NSArray<NSString *> *enabledBundles);
