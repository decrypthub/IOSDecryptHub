// Bounded observer work only. Never wrap an application original call in this guard.
#ifndef DH_CRYPTO_OBSERVER_H
#define DH_CRYPTO_OBSERVER_H
#import <Foundation/Foundation.h>
#import "dh_health.h"
#import "dh_capture.h"
#define DH_CRYPTO_STREAM_CAP ((NSUInteger)4 * 1024 * 1024)
#define DH_CRYPTO_FAMILY_CAP ((NSUInteger)16 * 1024 * 1024)
#define DH_CRYPTO_CONTEXT_CAP 256
static inline BOOL DHOperationCurrent(dh_cap_operation op, unsigned long long epoch) {
    return dh_capture_operation_enabled(op) && dh_capture_operation_epoch(op) == epoch;
}
// Observer exceptions must not change original outputs/return values. Private monitors
// below release on unwind; nested file/crypto hooks bypass observer work via this TLS.
#define DH_CRYPTO_OBSERVE(OP, ...) do { \
    ++dh_in_hook; \
    @try { __VA_ARGS__ } \
    @catch (NSException *exception) { (void)exception; dh_capture_note_skipped(OP, DH_SKIP_ERROR); } \
    @finally { --dh_in_hook; } \
} while (0)
#endif
