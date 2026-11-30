#import <Foundation/Foundation.h>

NSArray<NSString *> *DHCaptureGroupKeys(void);
NSArray<NSString *> *DHCaptureDigestKeys(void);
NSArray<NSDictionary *> *DHCaptureCatalogue(void);
NSDictionary *DHCaptureDefaultPolicy(void);
NSDictionary *DHCaptureValidatePolicy(id value);

// Agent-only adapter; the daemon links only the schema, never the process capture state.
NSDictionary *DHCaptureRuntimePolicy(void);
NSDictionary *DHCaptureApplyRuntimePolicy(NSDictionary *policy);
NSDictionary *DHDigestRuntimeBindings(void);
NSDictionary *DHCaptureRuntimeBindings(void);
NSDictionary *DHCaptureValidateBindings(id report);
