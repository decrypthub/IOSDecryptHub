#pragma once
#import <Foundation/Foundation.h>
#import "../../session/idh_capability_result.h"

// Private domain result construction; no transport, client or UI envelope.
static NSDictionary *tool_ok(NSDictionary *data) { return IDHCapabilitySuccess(data); }
static NSDictionary *tool_err(NSString *message) {
    return IDHCapabilityError(@"operation_failed", @{ @"message": message ?: @"failed" });
}

