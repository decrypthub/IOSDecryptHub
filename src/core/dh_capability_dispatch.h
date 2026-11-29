#pragma once
#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN
// Domain API usable by device IPC and independent local clients.
@interface DHCapabilityDispatcher : NSObject
+ (NSArray<NSDictionary *> *)operations;
+ (NSDictionary *)execute:(NSString *)name arguments:(NSDictionary *)arguments;
@end
NS_ASSUME_NONNULL_END
