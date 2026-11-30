#pragma once
#import <Foundation/Foundation.h>

// idhjd serial state queue owns the sole per-App durable settings source.
@interface IDHAppSettings : NSObject
- (instancetype)initWithPath:(NSString *)path;
- (NSDictionary *)snapshotForBundle:(NSString *)bundle processes:(NSArray<NSDictionary *> *)processes;
- (NSDictionary *)updateForBundle:(NSString *)bundle request:(NSDictionary *)request processes:(NSArray<NSDictionary *> *)processes;
- (NSDictionary *)deliveryForBundle:(NSString *)bundle;
@end
