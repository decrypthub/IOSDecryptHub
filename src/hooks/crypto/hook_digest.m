// hook_digest.m
// Hook CommonCrypto 摘要族: MD2/MD4/MD5 + SHA1/224/256/384/512
// 同时 hook 流式 _Init / _Update / _Final, 通过把每个 ctx 关联到一个累积 buffer 上,
// 在 _Final 时一次性产出完整的明文 + 摘要.
//
// 为什么这样做:
//   * 单参数版本 (CC_MD5/CC_SHA256 等) 一次拿到完整 data, 简单.
//   * 流式版本 update 时调用方可能切片喂入, 必须把切片粘起来才能看到完整明文.
//   * 用一个全局 NSMapTable (ctx指针 -> NSMutableData) 关联, _Final 时取出并清理.

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#import "fishhook.h"
#include "dh_capture_bindings.h"
#import "log_store.h"
#define DH_BOARD DH_DIAG_CRYPTO
#import "dh_health.h"
#import "dh_capture.h"
#import "dh_dlsym_redirect.h"

// =================== ctx <-> buffer 关联 ===================
@interface DHDigestCaptureContext : NSObject
@property (nonatomic, strong) NSMutableData *bytes;
@property (nonatomic) unsigned long long epoch;
@property (nonatomic) dh_cap_digest leaf;
@end
@implementation DHDigestCaptureContext
@end

static NSMapTable *gCtxBuffers = nil;     // ctx 是裸指针，手动维护生命周期
static dispatch_semaphore_t gCtxLock = nil;

static void digest_ctx_init(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gCtxBuffers = [NSMapTable mapTableWithKeyOptions:NSPointerFunctionsOpaqueMemory|NSPointerFunctionsOpaquePersonality
                                            valueOptions:NSPointerFunctionsStrongMemory];
        gCtxLock = dispatch_semaphore_create(1);
    });
}

static void digest_ctx_reset(void *ctx, dh_cap_digest leaf) {
    digest_ctx_init();
    dispatch_semaphore_wait(gCtxLock, DISPATCH_TIME_FOREVER);
    [gCtxBuffers removeObjectForKey:(__bridge id)ctx];
    if (dh_capture_digest_enabled(leaf)) {
        DHDigestCaptureContext *state = [DHDigestCaptureContext new];
        state.bytes = [NSMutableData data];
        state.epoch = dh_capture_digest_epoch(leaf);
        state.leaf = leaf;
        [gCtxBuffers setObject:state forKey:(__bridge id)ctx];
    }
    dispatch_semaphore_signal(gCtxLock);
}

static void digest_ctx_append(void *ctx, const void *data, NSUInteger len, dh_cap_digest leaf) {
    if (!data || len == 0) return;
    digest_ctx_init();
    dispatch_semaphore_wait(gCtxLock, DISPATCH_TIME_FOREVER);
    DHDigestCaptureContext *state = [gCtxBuffers objectForKey:(__bridge id)ctx];
    if (state && state.leaf == leaf && dh_capture_digest_enabled(leaf) &&
        state.epoch == dh_capture_digest_epoch(leaf)) [state.bytes appendBytes:data length:len];
    else [gCtxBuffers removeObjectForKey:(__bridge id)ctx];
    dispatch_semaphore_signal(gCtxLock);
}

static NSData *digest_ctx_take(void *ctx, dh_cap_digest leaf) {
    digest_ctx_init();
    dispatch_semaphore_wait(gCtxLock, DISPATCH_TIME_FOREVER);
    DHDigestCaptureContext *state = [gCtxBuffers objectForKey:(__bridge id)ctx];
    NSData *snap = state && state.leaf == leaf && dh_capture_digest_enabled(leaf) &&
        state.epoch == dh_capture_digest_epoch(leaf) ? [state.bytes copy] : nil;
    [gCtxBuffers removeObjectForKey:(__bridge id)ctx];
    dispatch_semaphore_signal(gCtxLock);
    return snap;
}

// =================== 通用记录函数 ===================
static void log_digest(dh_cap_digest leaf, NSString *algo, NSData *input, const void *md, size_t mdLen) {
    if (!dh_capture_digest_enabled(leaf) || !input || !md) return;
    DHLogEntry *e = [DHLogEntry new];
    e.category   = DHCategoryDigest;
    e.algorithm  = algo;
    e.operation  = @"digest";
    e.input      = input;
    e.output     = [NSData dataWithBytes:md length:mdLen];
    e.timestamp  = DHTimestampNow();
    e.callStack  = DHCallStackFiltered();
    [[DHLogStore shared] append:e];
}

// =================== one-shot hook ===================
#define DEF_ONESHOT(NAME, LEAF, ALG_STR, LEN)                                             \
    static unsigned char *(*orig_##NAME)(const void *, CC_LONG, unsigned char *);          \
    static unsigned char *hooked_##NAME(const void *data, CC_LONG len, unsigned char *md) {\
        unsigned char *r = orig_##NAME(data, len, md);                                     \
        if (!dh_capture_digest_enabled(LEAF) || !r) return r;                              \
        NSData *in = [NSData dataWithBytes:data length:len];                               \
        log_digest(LEAF, @ALG_STR, in, r, LEN);                                             \
        return r;                                                                          \
    }

DEF_ONESHOT(CC_MD2, DH_DIGEST_MD2, "MD2",     CC_MD2_DIGEST_LENGTH)
DEF_ONESHOT(CC_MD4, DH_DIGEST_MD4, "MD4",     CC_MD4_DIGEST_LENGTH)
DEF_ONESHOT(CC_MD5, DH_DIGEST_MD5, "MD5",     CC_MD5_DIGEST_LENGTH)
DEF_ONESHOT(CC_SHA1, DH_DIGEST_SHA1, "SHA1",    CC_SHA1_DIGEST_LENGTH)
DEF_ONESHOT(CC_SHA224, DH_DIGEST_SHA224, "SHA224",  CC_SHA224_DIGEST_LENGTH)
DEF_ONESHOT(CC_SHA256, DH_DIGEST_SHA256, "SHA256",  CC_SHA256_DIGEST_LENGTH)
DEF_ONESHOT(CC_SHA384, DH_DIGEST_SHA384, "SHA384",  CC_SHA384_DIGEST_LENGTH)
DEF_ONESHOT(CC_SHA512, DH_DIGEST_SHA512, "SHA512",  CC_SHA512_DIGEST_LENGTH)

// =================== streaming hook 模板 ===================
// CC_<X>_Init(ctx); CC_<X>_Update(ctx, data, len); CC_<X>_Final(md, ctx);
#define DEF_STREAM(NAME, LEAF, CTX_T, ALG_STR, LEN)                                                    \
    static int (*orig_##NAME##_Init)(CTX_T *);                                                          \
    static int (*orig_##NAME##_Update)(CTX_T *, const void *, CC_LONG);                                 \
    static int (*orig_##NAME##_Final)(unsigned char *, CTX_T *);                                        \
    static int hooked_##NAME##_Init(CTX_T *c) {                                                         \
        int r = orig_##NAME##_Init(c);                                                                  \
        digest_ctx_reset(c, LEAF);                                                                      \
        return r;                                                                                       \
    }                                                                                                   \
    static int hooked_##NAME##_Update(CTX_T *c, const void *data, CC_LONG len) {                        \
        digest_ctx_append(c, data, len, LEAF);                                                          \
        return orig_##NAME##_Update(c, data, len);                                                      \
    }                                                                                                   \
    static int hooked_##NAME##_Final(unsigned char *md, CTX_T *c) {                                     \
        int r = orig_##NAME##_Final(md, c);                                                             \
        NSData *full = digest_ctx_take(c, LEAF);                                                        \
        if (r) log_digest(LEAF, @ALG_STR " (streaming)", full, md, LEN);                                 \
        return r;                                                                                       \
    }

DEF_STREAM(CC_MD2, DH_DIGEST_MD2, CC_MD2_CTX,    "MD2",    CC_MD2_DIGEST_LENGTH)
DEF_STREAM(CC_MD4, DH_DIGEST_MD4, CC_MD4_CTX,    "MD4",    CC_MD4_DIGEST_LENGTH)
DEF_STREAM(CC_MD5, DH_DIGEST_MD5, CC_MD5_CTX,    "MD5",    CC_MD5_DIGEST_LENGTH)
DEF_STREAM(CC_SHA1, DH_DIGEST_SHA1, CC_SHA1_CTX,   "SHA1",   CC_SHA1_DIGEST_LENGTH)
DEF_STREAM(CC_SHA224, DH_DIGEST_SHA224, CC_SHA256_CTX, "SHA224", CC_SHA224_DIGEST_LENGTH)
DEF_STREAM(CC_SHA256, DH_DIGEST_SHA256, CC_SHA256_CTX, "SHA256", CC_SHA256_DIGEST_LENGTH)
DEF_STREAM(CC_SHA384, DH_DIGEST_SHA384, CC_SHA512_CTX, "SHA384", CC_SHA384_DIGEST_LENGTH)
DEF_STREAM(CC_SHA512, DH_DIGEST_SHA512, CC_SHA512_CTX, "SHA512", CC_SHA512_DIGEST_LENGTH)

// Report original-pointer readiness, not a claim that every image/import slot is covered.
NSDictionary *DHDigestRuntimeBindings(void) {
#define BINDINGS(NAME) @#NAME:(orig_##NAME ? @YES : @NO), @#NAME "_Init":(orig_##NAME##_Init ? @YES : @NO), \
    @#NAME "_Update":(orig_##NAME##_Update ? @YES : @NO), @#NAME "_Final":(orig_##NAME##_Final ? @YES : @NO)
    return @{ BINDINGS(CC_MD2), BINDINGS(CC_MD4), BINDINGS(CC_MD5), BINDINGS(CC_SHA1),
              BINDINGS(CC_SHA224), BINDINGS(CC_SHA256), BINDINGS(CC_SHA384), BINDINGS(CC_SHA512) };
#undef BINDINGS
}

// =================== 注册 ===================
void dh_install_digest_hooks(void) {
    struct rebinding r[] = {
        // one-shot
        {"CC_MD2",    hooked_CC_MD2,    (void **)&orig_CC_MD2},
        {"CC_MD4",    hooked_CC_MD4,    (void **)&orig_CC_MD4},
        {"CC_MD5",    hooked_CC_MD5,    (void **)&orig_CC_MD5},
        {"CC_SHA1",   hooked_CC_SHA1,   (void **)&orig_CC_SHA1},
        {"CC_SHA224", hooked_CC_SHA224, (void **)&orig_CC_SHA224},
        {"CC_SHA256", hooked_CC_SHA256, (void **)&orig_CC_SHA256},
        {"CC_SHA384", hooked_CC_SHA384, (void **)&orig_CC_SHA384},
        {"CC_SHA512", hooked_CC_SHA512, (void **)&orig_CC_SHA512},
        // streaming - init/update/final * 8
        {"CC_MD2_Init",     hooked_CC_MD2_Init,    (void **)&orig_CC_MD2_Init},
        {"CC_MD2_Update",   hooked_CC_MD2_Update,  (void **)&orig_CC_MD2_Update},
        {"CC_MD2_Final",    hooked_CC_MD2_Final,   (void **)&orig_CC_MD2_Final},
        {"CC_MD4_Init",     hooked_CC_MD4_Init,    (void **)&orig_CC_MD4_Init},
        {"CC_MD4_Update",   hooked_CC_MD4_Update,  (void **)&orig_CC_MD4_Update},
        {"CC_MD4_Final",    hooked_CC_MD4_Final,   (void **)&orig_CC_MD4_Final},
        {"CC_MD5_Init",     hooked_CC_MD5_Init,    (void **)&orig_CC_MD5_Init},
        {"CC_MD5_Update",   hooked_CC_MD5_Update,  (void **)&orig_CC_MD5_Update},
        {"CC_MD5_Final",    hooked_CC_MD5_Final,   (void **)&orig_CC_MD5_Final},
        {"CC_SHA1_Init",    hooked_CC_SHA1_Init,   (void **)&orig_CC_SHA1_Init},
        {"CC_SHA1_Update",  hooked_CC_SHA1_Update, (void **)&orig_CC_SHA1_Update},
        {"CC_SHA1_Final",   hooked_CC_SHA1_Final,  (void **)&orig_CC_SHA1_Final},
        {"CC_SHA224_Init",  hooked_CC_SHA224_Init,    (void **)&orig_CC_SHA224_Init},
        {"CC_SHA224_Update",hooked_CC_SHA224_Update,  (void **)&orig_CC_SHA224_Update},
        {"CC_SHA224_Final", hooked_CC_SHA224_Final,   (void **)&orig_CC_SHA224_Final},
        {"CC_SHA256_Init",  hooked_CC_SHA256_Init,    (void **)&orig_CC_SHA256_Init},
        {"CC_SHA256_Update",hooked_CC_SHA256_Update,  (void **)&orig_CC_SHA256_Update},
        {"CC_SHA256_Final", hooked_CC_SHA256_Final,   (void **)&orig_CC_SHA256_Final},
        {"CC_SHA384_Init",  hooked_CC_SHA384_Init,    (void **)&orig_CC_SHA384_Init},
        {"CC_SHA384_Update",hooked_CC_SHA384_Update,  (void **)&orig_CC_SHA384_Update},
        {"CC_SHA384_Final", hooked_CC_SHA384_Final,   (void **)&orig_CC_SHA384_Final},
        {"CC_SHA512_Init",  hooked_CC_SHA512_Init,    (void **)&orig_CC_SHA512_Init},
        {"CC_SHA512_Update",hooked_CC_SHA512_Update,  (void **)&orig_CC_SHA512_Update},
        {"CC_SHA512_Final", hooked_CC_SHA512_Final,   (void **)&orig_CC_SHA512_Final},
    };
    DHRebindCaptureSymbols(r, sizeof(r)/sizeof(r[0]));
    dh_dlsym_register_rebindings(r, sizeof(r)/sizeof(r[0]));
    // 安装后自检(fail-loud): 没匹配到的符号其 orig 指针仍为 NULL = 没挂上.
    // CommonCrypto 属 libSystem, 注入时必已加载, 此处检查可靠.
    // 例外: MD2/MD4 已废弃, 新系统(iOS 26+)可能不再导出这些符号, 属 best-effort.
    // 它们没挂上是系统行为而非我们的失效, 不纳入告警 —— 否则常态化误报会淹没真正的告警(狼来了).
    for (size_t k = 0; k < sizeof(r)/sizeof(r[0]); k++) {
        if (strstr(r[k].name, "MD2") || strstr(r[k].name, "MD4")) continue;
        if (r[k].replaced && *(void **)r[k].replaced == NULL) dh_health_hook_fail(DH_DIAG_CRYPTO, r[k].name);
    }
}
