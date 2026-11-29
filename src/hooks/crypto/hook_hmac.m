// hook_hmac.m
// Hook CommonHMAC: CCHmac 一次性 + CCHmacInit/Update/Final 流式
// 把 (key, alg, data) 串起来, 在 Final 时记录完整摘要.

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonHMAC.h>
#import "fishhook.h"
#include "dh_capture_bindings.h"
#import "log_store.h"
#define DH_BOARD DH_DIAG_CRYPTO
#import "dh_health.h"
#import "dh_capture.h"
#import "dh_dlsym_redirect.h"
#import "dh_crypto_observer.h"

static NSString *hmac_alg_name(CCHmacAlgorithm a) {
    switch (a) {
        case kCCHmacAlgSHA1:    return @"HMAC-SHA1";
        case kCCHmacAlgMD5:     return @"HMAC-MD5";
        case kCCHmacAlgSHA256:  return @"HMAC-SHA256";
        case kCCHmacAlgSHA384:  return @"HMAC-SHA384";
        case kCCHmacAlgSHA512:  return @"HMAC-SHA512";
        case kCCHmacAlgSHA224:  return @"HMAC-SHA224";
        default:                return [NSString stringWithFormat:@"HMAC-Alg(%u)", (unsigned)a];
    }
}

static size_t hmac_out_len(CCHmacAlgorithm a) {
    switch (a) {
        case kCCHmacAlgSHA1:    return CC_SHA1_DIGEST_LENGTH;
        case kCCHmacAlgMD5:     return CC_MD5_DIGEST_LENGTH;
        case kCCHmacAlgSHA224:  return CC_SHA224_DIGEST_LENGTH;
        case kCCHmacAlgSHA256:  return CC_SHA256_DIGEST_LENGTH;
        case kCCHmacAlgSHA384:  return CC_SHA384_DIGEST_LENGTH;
        case kCCHmacAlgSHA512:  return CC_SHA512_DIGEST_LENGTH;
        default:                return 0;
    }
}


@interface DHHmacState : NSObject
@property (nonatomic) CCHmacAlgorithm alg;
@property (nonatomic) unsigned long long epoch;
@property (nonatomic, strong) NSData *key;
@property (nonatomic, strong) NSMutableData *acc;
@end
@implementation DHHmacState
@end
static NSMutableDictionary<NSValue *, DHHmacState *> *gHmacStates;
static NSObject *gHmacLock;
static NSUInteger gHmacBytes;
static void hmac_state_init(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gHmacStates=[NSMutableDictionary new]; gHmacLock=[NSObject new]; });
}
static void hmac_remove_locked(NSValue *key) {
    DHHmacState *s=gHmacStates[key];
    if (s) { gHmacBytes-=s.key.length+s.acc.length; [gHmacStates removeObjectForKey:key]; }
}
static void hmac_begin(CCHmacContext *ctx, CCHmacAlgorithm alg, const void *key, size_t len) {
    hmac_state_init();
    @synchronized(gHmacLock) {
        // NSValue keys are objects; never enumerate opaque C pointers as retained ids.
        for (NSValue *k in gHmacStates.allKeys)
            if (!DHOperationCurrent(DH_OP_HMAC_STREAM,gHmacStates[k].epoch)) hmac_remove_locked(k);
        NSValue *k=[NSValue valueWithPointer:ctx]; hmac_remove_locked(k);
        if (!dh_capture_operation_enabled(DH_OP_HMAC_STREAM)) { dh_capture_note_skipped(DH_OP_HMAC_STREAM,DH_SKIP_DISABLED); return; }
        if (!ctx || (!key && len)) { dh_capture_note_skipped(DH_OP_HMAC_STREAM,DH_SKIP_ERROR); return; }
        if (len>DH_CRYPTO_STREAM_CAP || len>DH_CRYPTO_FAMILY_CAP-gHmacBytes || gHmacStates.count>=DH_CRYPTO_CONTEXT_CAP) {
            dh_capture_note_skipped(DH_OP_HMAC_STREAM,DH_SKIP_BUDGET); return;
        }
        DHHmacState *s=[DHHmacState new]; s.epoch=dh_capture_operation_epoch(DH_OP_HMAC_STREAM); s.alg=alg;
        s.key=len ? [NSData dataWithBytes:key length:len] : [NSData data]; s.acc=[NSMutableData data];
        if (!DHOperationCurrent(DH_OP_HMAC_STREAM,s.epoch)) { dh_capture_note_skipped(DH_OP_HMAC_STREAM,DH_SKIP_POLICY_CHANGED); return; }
        gHmacStates[k]=s; gHmacBytes+=len;
    }
}
static void hmac_append(CCHmacContext *ctx, const void *data, size_t len) {
    hmac_state_init();
    @synchronized(gHmacLock) {
        NSValue *k=[NSValue valueWithPointer:ctx]; DHHmacState *s=gHmacStates[k];
        if (!s) { dh_capture_note_skipped(DH_OP_HMAC_STREAM,dh_capture_operation_enabled(DH_OP_HMAC_STREAM)?DH_SKIP_UNTRACKED:DH_SKIP_DISABLED); return; }
        if (!DHOperationCurrent(DH_OP_HMAC_STREAM,s.epoch)) {
            hmac_remove_locked(k); dh_capture_note_skipped(DH_OP_HMAC_STREAM,DH_SKIP_POLICY_CHANGED); return;
        }
        if ((!data && len) || len>DH_CRYPTO_STREAM_CAP-s.key.length-s.acc.length || len>DH_CRYPTO_FAMILY_CAP-gHmacBytes) {
            hmac_remove_locked(k); dh_capture_note_skipped(DH_OP_HMAC_STREAM,(!data && len)?DH_SKIP_ERROR:DH_SKIP_BUDGET); return;
        }
        if (len) { [s.acc appendBytes:data length:len]; gHmacBytes+=len; }
    }
}
static void hmac_publish(CCHmacAlgorithm alg, NSData *key, NSData *input, const void *mac, BOOL streaming,
                         dh_cap_operation op, unsigned long long epoch) {
    size_t len=hmac_out_len(alg);
    if (!mac || !len || !input || !DHOperationCurrent(op,epoch)) return;
    DHLogEntry *e=[DHLogEntry new]; e.category=DHCategoryHMAC;
    e.algorithm=streaming?[hmac_alg_name(alg) stringByAppendingString:@" (streaming)"]:hmac_alg_name(alg);
    e.operation=@"digest"; e.key=key; e.input=input; e.output=[NSData dataWithBytes:mac length:len];
    e.timestamp=DHTimestampNow(); e.callStack=DHCallStackFiltered();
    if (DHOperationCurrent(op,epoch)) [[DHLogStore shared] append:e];
}
static void hmac_finish(CCHmacContext *ctx, const void *mac) {
    hmac_state_init(); DHHmacState *s;
    @synchronized(gHmacLock) { NSValue *k=[NSValue valueWithPointer:ctx]; s=gHmacStates[k]; hmac_remove_locked(k); }
    if (!s) { dh_capture_note_skipped(DH_OP_HMAC_STREAM,dh_capture_operation_enabled(DH_OP_HMAC_STREAM)?DH_SKIP_UNTRACKED:DH_SKIP_DISABLED); return; }
    if (!DHOperationCurrent(DH_OP_HMAC_STREAM,s.epoch)) { dh_capture_note_skipped(DH_OP_HMAC_STREAM,DH_SKIP_POLICY_CHANGED); return; }
    hmac_publish(s.alg,s.key,[s.acc copy],mac,YES,DH_OP_HMAC_STREAM,s.epoch);
}

static BOOL hmac_reserve_one(NSUInteger bytes) {
    hmac_state_init(); @synchronized(gHmacLock) {
        if (bytes>DH_CRYPTO_FAMILY_CAP-gHmacBytes) return NO;
        gHmacBytes+=bytes;return YES;
    }
}
static void hmac_release_one(NSUInteger bytes) { @synchronized(gHmacLock) {gHmacBytes-=bytes;} }
static void (*orig_CCHmac)(CCHmacAlgorithm,const void *,size_t,const void *,size_t,void *);
static void hooked_CCHmac(CCHmacAlgorithm alg,const void *key,size_t keyLen,const void *data,size_t len,void *out) {
    if (dh_in_hook) { orig_CCHmac(alg,key,keyLen,data,len,out); return; }
    NSData *keyCopy=nil,*input=nil; NSUInteger reserved=0; unsigned long long epoch=dh_capture_operation_epoch(DH_OP_HMAC_ONESHOT);
    DH_CRYPTO_OBSERVE(DH_OP_HMAC_ONESHOT,
        if (!dh_capture_operation_enabled(DH_OP_HMAC_ONESHOT)) dh_capture_note_skipped(DH_OP_HMAC_ONESHOT,DH_SKIP_DISABLED);
        else if (len>DH_CRYPTO_STREAM_CAP-64 || keyLen>DH_CRYPTO_STREAM_CAP-64-len) dh_capture_note_skipped(DH_OP_HMAC_ONESHOT,DH_SKIP_BUDGET);
        else if ((!key && keyLen) || (!data && len)) dh_capture_note_skipped(DH_OP_HMAC_ONESHOT,DH_SKIP_ERROR);
        else if (!hmac_reserve_one(len+keyLen+64)) dh_capture_note_skipped(DH_OP_HMAC_ONESHOT,DH_SKIP_BUDGET);
        else { reserved=len+keyLen+64; keyCopy=keyLen?[NSData dataWithBytes:key length:keyLen]:[NSData data]; input=len?[NSData dataWithBytes:data length:len]:[NSData data]; }
    );
    orig_CCHmac(alg,key,keyLen,data,len,out);
    DH_CRYPTO_OBSERVE(DH_OP_HMAC_ONESHOT, hmac_publish(alg,keyCopy,input,out,NO,DH_OP_HMAC_ONESHOT,epoch););
    if (reserved) { DH_CRYPTO_OBSERVE(DH_OP_HMAC_ONESHOT,hmac_release_one(reserved);); }
}
static void (*orig_CCHmacInit)(CCHmacContext *,CCHmacAlgorithm,const void *,size_t);
static void hooked_CCHmacInit(CCHmacContext *ctx,CCHmacAlgorithm alg,const void *key,size_t len) {
    if (!dh_in_hook) { DH_CRYPTO_OBSERVE(DH_OP_HMAC_STREAM,hmac_begin(ctx,alg,key,len);); }
    orig_CCHmacInit(ctx,alg,key,len);
}
static void (*orig_CCHmacUpdate)(CCHmacContext *,const void *,size_t);
static void hooked_CCHmacUpdate(CCHmacContext *ctx,const void *data,size_t len) {
    if (!dh_in_hook) { DH_CRYPTO_OBSERVE(DH_OP_HMAC_STREAM,hmac_append(ctx,data,len);); }
    orig_CCHmacUpdate(ctx,data,len);
}
static void (*orig_CCHmacFinal)(CCHmacContext *,void *);
static void hooked_CCHmacFinal(CCHmacContext *ctx,void *out) {
    orig_CCHmacFinal(ctx,out);
    if (!dh_in_hook) { DH_CRYPTO_OBSERVE(DH_OP_HMAC_STREAM,hmac_finish(ctx,out);); }
}
NSDictionary *DHHmacRuntimeBindings(void) {
    return @{@"CCHmac":@(orig_CCHmac!=NULL),@"CCHmacInit":@(orig_CCHmacInit!=NULL),
             @"CCHmacUpdate":@(orig_CCHmacUpdate!=NULL),@"CCHmacFinal":@(orig_CCHmacFinal!=NULL)};
}

void dh_install_hmac_hooks(void) {
    struct rebinding r[] = {
        {"CCHmac",       hooked_CCHmac,       (void **)&orig_CCHmac},
        {"CCHmacInit",   hooked_CCHmacInit,   (void **)&orig_CCHmacInit},
        {"CCHmacUpdate", hooked_CCHmacUpdate, (void **)&orig_CCHmacUpdate},
        {"CCHmacFinal",  hooked_CCHmacFinal,  (void **)&orig_CCHmacFinal},
    };
    DHRebindCaptureSymbols(r, sizeof(r)/sizeof(r[0]));
    dh_dlsym_register_rebindings(r, sizeof(r)/sizeof(r[0]));
    // 安装后自检(fail-loud): orig 仍为 NULL 即没挂上. CommonCrypto 注入时必已加载.
    for (size_t k = 0; k < sizeof(r)/sizeof(r[0]); k++)
        if (r[k].replaced && *(void **)r[k].replaced == NULL) dh_health_hook_fail(DH_DIAG_CRYPTO, r[k].name);
}
