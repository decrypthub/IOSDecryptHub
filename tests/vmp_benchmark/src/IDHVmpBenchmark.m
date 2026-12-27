#import <Foundation/Foundation.h>
#include "vmp_bench.h"

@interface IDHVmpBenchmark : NSObject
+ (NSData *)signLevel:(NSInteger)level
              payload:(NSData *)payload
            timestamp:(uint64_t)tsSec
                nonce:(uint32_t)nonce
             deviceId:(NSString *)deviceId;
+ (NSData *)registerL4Session:(NSData *)seed;
+ (NSData *)signL4Payload:(NSData *)payload
                timestamp:(uint64_t)tsSec
                    nonce:(uint32_t)nonce
                 deviceId:(NSString *)deviceId
             sessionToken:(NSData *)token
              runtimeSalt:(NSString *)salt;
+ (uint32_t)tamperStatus;
@end

static int ios_salt_cb(void *ctx, char *buf, size_t cap) {
    NSString *s = (__bridge NSString *)ctx;
    const char *u = s.UTF8String;
    if (!u || !buf || cap < 2) return -1;
    size_t n = strlen(u);
    if (n >= cap) n = cap - 1;
    memcpy(buf, u, n);
    buf[n] = '\0';
    return (int)n;
}

@implementation IDHVmpBenchmark

+ (NSData *)signLevel:(NSInteger)level
              payload:(NSData *)payload
            timestamp:(uint64_t)tsSec
                nonce:(uint32_t)nonce
             deviceId:(NSString *)deviceId {
    if (!payload || !deviceId) return nil;
    uint8_t out32[32] = {0};
    int rc = -1;
    const uint8_t *bytes = (const uint8_t *)payload.bytes;
    size_t len = (size_t)payload.length;
    const char *dev = deviceId.UTF8String;
    if (level == 1) rc = vmp_l1_sign(bytes, len, tsSec, nonce, dev, out32);
    else if (level == 2) rc = vmp_l2_sign(bytes, len, tsSec, nonce, dev, out32);
    else if (level == 3) rc = vmp_l3_sign(bytes, len, tsSec, nonce, dev, out32);
    else if (level == 4) rc = vmp_l3_sign_threaded(bytes, len, tsSec, nonce, dev, out32);
    if (rc != 32) return nil;
    return [NSData dataWithBytes:out32 length:32];
}

+ (NSData *)registerL4Session:(NSData *)seed {
    if (!seed || seed.length == 0) return nil;
    uint8_t tok[32] = {0};
    if (vmp_l4_register_session((const uint8_t *)seed.bytes, (size_t)seed.length, tok) != 32) return nil;
    return [NSData dataWithBytes:tok length:32];
}

+ (NSData *)signL4Payload:(NSData *)payload
                timestamp:(uint64_t)tsSec
                    nonce:(uint32_t)nonce
                 deviceId:(NSString *)deviceId
             sessionToken:(NSData *)token
              runtimeSalt:(NSString *)salt {
    if (!payload || !deviceId) return nil;
    uint8_t out32[32] = {0};
    const uint8_t *tokPtr = (token && token.length == 32) ? (const uint8_t *)token.bytes : NULL;
    int rc = vmp_l4_sign((const uint8_t *)payload.bytes, (size_t)payload.length,
                         tsSec, nonce, deviceId.UTF8String, tokPtr,
                         salt ? ios_salt_cb : NULL, (__bridge void *)salt, out32);
    if (rc != 32) return nil;
    return [NSData dataWithBytes:out32 length:32];
}

+ (uint32_t)tamperStatus {
    return vmp_l3_tamper_status();
}

@end
