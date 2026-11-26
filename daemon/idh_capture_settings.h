#import <Foundation/Foundation.h>

// Called only on idhjd's existing serial state queue. No process capture globals are linked here.
@interface IDHCaptureSettings : NSObject
- (instancetype)initWithPath:(NSString *)path;
- (NSDictionary *)snapshotForBundle:(NSString *)bundle processes:(NSArray<NSDictionary *> *)processes;
- (NSDictionary *)updateForBundle:(NSString *)bundle request:(NSDictionary *)request processes:(NSArray<NSDictionary *> *)processes;
- (void)observePolicy:(NSDictionary *)policy bundle:(NSString *)bundle mayAdopt:(BOOL)mayAdopt;
- (NSDictionary *)deliveryForBundle:(NSString *)bundle;
@end
