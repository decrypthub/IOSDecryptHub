#pragma once
#import <Foundation/Foundation.h>

// Each domain is a separately compiled implementation, never textual .m inclusion.
// nil means this domain does not own the name; public unknown/error handling is central.
NSDictionary * _Nullable DHCapabilityAnalysisExecute(NSString *name, NSDictionary *arguments);
NSDictionary * _Nullable DHCapabilitySymbolsExecute(NSString *name, NSDictionary *arguments);
NSDictionary * _Nullable DHCapabilityObjcExecute(NSString *name, NSDictionary *arguments);
NSDictionary * _Nullable DHCapabilityMemoryExecute(NSString *name, NSDictionary *arguments);
NSDictionary * _Nullable DHCapabilityEventsExecute(NSString *name, NSDictionary *arguments);
NSDictionary * _Nullable DHCapabilityHooksExecute(NSString *name, NSDictionary *arguments);
NSDictionary * _Nullable DHCapabilityFlowExecute(NSString *name, NSDictionary *arguments);
NSDictionary * _Nullable DHCapabilityStateExecute(NSString *name, NSDictionary *arguments);
NSDictionary * _Nullable DHCapabilityResourcesExecute(NSString *name, NSDictionary *arguments);
NSArray<NSDictionary *> *DHCapabilityOperationDefinitions(void);
