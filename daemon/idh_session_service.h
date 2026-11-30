#import <Foundation/Foundation.h>

@interface IDHSessionService : NSObject
- (instancetype)initWithManagerExecutable:(NSString *)path scopePreferences:(NSString *)scopePath;
@property (nonatomic, copy) NSString *apiStatus;
// Actual HTTP state; listener ownership stays in idhjd, not in the domain service.
@property (nonatomic) BOOL remoteListen;
@property (nonatomic, copy) NSDictionary *(^remoteListenChange)(BOOL enabled);
- (void)expire;
- (NSArray<NSString *> *)enabledAgentBundles;
- (NSDictionary *)health;
- (NSDictionary *)productContract;
// Shared domain request path; call outside the state queue.
- (NSDictionary *)deviceRequest:(id)request queue:(dispatch_queue_t)queue;
- (NSDictionary *)localDeviceRequest:(id)request executable:(NSString *)executable queue:(dispatch_queue_t)queue;
- (NSDictionary *)settingsSnapshot;
- (NSDictionary *)updateSettings:(NSDictionary *)request;
- (NSDictionary *)appSettingsForBundle:(NSString *)bundle;
- (NSDictionary *)updateAppSettingsForBundle:(NSString *)bundle request:(NSDictionary *)request;
- (NSDictionary *)processIdentity:(NSDictionary *)arguments;
- (NSDictionary *)forwardTool:(NSString *)name
                    arguments:(NSDictionary *)arguments
                        queue:(dispatch_queue_t)queue;
- (NSDictionary *)handleLocalMessage:(NSDictionary *)message
                          executable:(NSString *)executable pid:(pid_t)pid audit:(NSData *)audit;
- (NSDictionary *)read:(NSString *)tool arguments:(NSDictionary *)arguments;
@end
