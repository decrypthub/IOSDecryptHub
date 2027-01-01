#ifndef DH_NATIVE_CALL_H
#define DH_NATIVE_CALL_H

#import <Foundation/Foundation.h>

// Lightweight direct ARM64 native function invocation (no QBDI VM overhead).
// Gated by allow_mutation:true; supports x0..x7, d0..d7, x8 sret, and mutable buffers[].
NSDictionary *dh_native_call_execute(NSDictionary *args);

#endif
