// hook_symmetric.m
// Hook 对称加密: CCCrypt (一次性) 和 CCCryptorCreate*/CCCryptorUpdate/CCCryptorFinal (流式)
// 算法包括 AES / DES / 3DES / CAST / RC2 / RC4 / Blowfish

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCryptor.h>
#import "fishhook.h"
#include "dh_capture_bindings.h"
#import "log_store.h"
#define DH_BOARD DH_DIAG_CRYPTO
#import "dh_health.h"
#import "dh_capture.h"
#import "dh_dlsym_redirect.h"
#import "dh_crypto_observer.h"

static NSString *sym_alg_name(CCAlgorithm a) {
    switch (a) {
        case kCCAlgorithmAES:      return @"AES";
        case kCCAlgorithmDES:      return @"DES";
        case kCCAlgorithm3DES:     return @"3DES";
        case kCCAlgorithmCAST:     return @"CAST";
        case kCCAlgorithmRC4:      return @"RC4";
        case kCCAlgorithmRC2:      return @"RC2";
        case kCCAlgorithmBlowfish: return @"Blowfish";
        default: return [NSString stringWithFormat:@"Alg(%u)", (unsigned)a];
    }
}

static NSString *sym_mode_name(CCMode m) {
    switch (m) {
        case kCCModeECB: return @"ECB";
        case kCCModeCBC: return @"CBC";
        case kCCModeCFB: return @"CFB";
        case kCCModeCTR: return @"CTR";
        case kCCModeOFB: return @"OFB";
        case kCCModeRC4: return @"RC4";
        case kCCModeCFB8:return @"CFB8";
        default: return [NSString stringWithFormat:@"Mode(%u)", (unsigned)m];
    }
}

static NSString *sym_pad_name(CCPadding p) {
    switch (p) {
        case ccNoPadding:  return @"NoPad";
        case ccPKCS7Padding: return @"PKCS7";
        default: return [NSString stringWithFormat:@"Pad(%u)", (unsigned)p];
    }
}

static NSString *sym_op_name(CCOperation o) {
    switch (o) {
        case kCCEncrypt: return @"encrypt";
        case kCCDecrypt: return @"decrypt";
        default: return [NSString stringWithFormat:@"op(%u)", (unsigned)o];
    }
}

static NSString *sym_full_name(CCAlgorithm alg, NSInteger keyLenBytes, CCMode mode, CCPadding pad) {
    NSString *algo = sym_alg_name(alg);
    NSInteger bits = keyLenBytes * 8;
    if (alg == kCCAlgorithmRC4) {
        return bits > 0 ? [NSString stringWithFormat:@"RC4-%ld", (long)bits] : @"RC4";
    }
    if (alg == kCCAlgorithmAES && (bits == 128 || bits == 192 || bits == 256)) {
        algo = [NSString stringWithFormat:@"AES-%ld", (long)bits];
    }
    return [NSString stringWithFormat:@"%@-%@-%@", algo, sym_mode_name(mode), sym_pad_name(pad)];
}


@interface DHCryptorState : NSObject
@property (nonatomic, copy) NSString *algoDesc;
@property (nonatomic, copy) NSString *opDesc;
@property (nonatomic, strong) NSData *key;
@property (nonatomic, strong) NSData *iv;
@property (nonatomic, strong) NSMutableData *accIn;
@property (nonatomic, strong) NSMutableData *accOut;
@property (nonatomic) unsigned long long epoch;
@property (nonatomic) NSUInteger ivLen;
@property (nonatomic) BOOL active;
@end
@implementation DHCryptorState
@end
static NSMutableDictionary<NSValue *,DHCryptorState *> *gCryptorStates;
static NSObject *gCryptorLock;
static NSUInteger gCryptorBytes;
static void cryptor_state_init(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gCryptorStates=[NSMutableDictionary new]; gCryptorLock=[NSObject new]; });
}
static NSUInteger cryptor_cost(DHCryptorState *s) { return s.key.length+s.iv.length+s.accIn.length+s.accOut.length; }
static void cryptor_remove_locked(NSValue *k) {
    DHCryptorState *s=gCryptorStates[k]; if (s) { gCryptorBytes-=cryptor_cost(s); [gCryptorStates removeObjectForKey:k]; }
}
static void cryptor_invalidate_locked(DHCryptorState *s) {
    gCryptorBytes-=s.accIn.length+s.accOut.length; s.accIn=nil; s.accOut=nil; s.active=NO;
}
static NSData *cryptor_iv(const void *iv,NSUInteger len) {
    static const unsigned char zeros[16]={0};
    return len ? [NSData dataWithBytes:iv?:zeros length:len] : nil;
}
static DHCryptorState *cryptor_metadata(CCOperation op,CCAlgorithm alg,CCMode mode,CCPadding pad,const void *key,size_t keyLen,const void *iv) {
    DHCryptorState *s=[DHCryptorState new]; s.algoDesc=sym_full_name(alg,keyLen,mode,pad); s.opDesc=sym_op_name(op);
    s.ivLen=(mode==kCCModeECB || alg==kCCAlgorithmRC4)?0:(alg==kCCAlgorithmAES?16:8);
    s.key=keyLen?[NSData dataWithBytes:key length:keyLen]:[NSData data]; s.iv=cryptor_iv(iv,s.ivLen);
    s.accIn=[NSMutableData data];s.accOut=[NSMutableData data];s.active=YES;
    s.epoch=dh_capture_operation_epoch(DH_OP_SYMMETRIC_STREAM); return s;
}
static void cryptor_begin(CCCryptorRef ref,CCOperation op,CCAlgorithm alg,CCMode mode,CCPadding pad,const void *key,size_t keyLen,const void *iv) {
    cryptor_state_init();
    @synchronized(gCryptorLock) {
        NSValue *k=[NSValue valueWithPointer:ref]; cryptor_remove_locked(k);
        if (!dh_capture_operation_enabled(DH_OP_SYMMETRIC_STREAM)) { dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_DISABLED); return; }
        // Reclaim abandoned invalid/inactive observers under pressure, not App cryptors.
        if (gCryptorStates.count>=DH_CRYPTO_CONTEXT_CAP) for (NSValue *other in gCryptorStates.allKeys) {
            DHCryptorState *s=gCryptorStates[other];
            if (!s.active || !DHOperationCurrent(DH_OP_SYMMETRIC_STREAM,s.epoch)) cryptor_remove_locked(other);
        }
        if (keyLen>DH_CRYPTO_STREAM_CAP-16 || keyLen+16>DH_CRYPTO_FAMILY_CAP-gCryptorBytes || gCryptorStates.count>=DH_CRYPTO_CONTEXT_CAP) {
            dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_BUDGET); return;
        }
        if (!ref || (!key && keyLen)) { dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_ERROR); return; }
        DHCryptorState *s=cryptor_metadata(op,alg,mode,pad,key,keyLen,iv);
        if (!DHOperationCurrent(DH_OP_SYMMETRIC_STREAM,s.epoch)) { dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_POLICY_CHANGED); return; }
        gCryptorStates[k]=s;gCryptorBytes+=cryptor_cost(s);
    }
}
// Snapshot input BEFORE the original can overwrite an in-place input/output buffer.
static DHCryptorState *cryptor_before(CCCryptorRef ref,const void *data,size_t len) {
    cryptor_state_init();
    @synchronized(gCryptorLock) {
        DHCryptorState *s=gCryptorStates[[NSValue valueWithPointer:ref]];
        if (!s || !s.active) { dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,dh_capture_operation_enabled(DH_OP_SYMMETRIC_STREAM)?DH_SKIP_UNTRACKED:DH_SKIP_DISABLED); return nil; }
        if (!DHOperationCurrent(DH_OP_SYMMETRIC_STREAM,s.epoch)) {
            cryptor_invalidate_locked(s);dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_POLICY_CHANGED);return nil;
        }
        if ((!data && len) || len>DH_CRYPTO_STREAM_CAP-cryptor_cost(s) || len>DH_CRYPTO_FAMILY_CAP-gCryptorBytes) {
            cryptor_invalidate_locked(s);dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,(!data&&len)?DH_SKIP_ERROR:DH_SKIP_BUDGET);return nil;
        }
        if (len) { [s.accIn appendBytes:data length:len];gCryptorBytes+=len; }return s;
    }
}
static void cryptor_after(CCCryptorRef ref,DHCryptorState *expected,CCCryptorStatus result,const void *out,size_t available,size_t moved,BOOL final) {
    if (!expected) return;
    DHLogEntry *e=nil;unsigned long long epoch=expected.epoch;
    @synchronized(gCryptorLock) {
        DHCryptorState *s=gCryptorStates[[NSValue valueWithPointer:ref]];
        if (s!=expected || !s.active) return;
        if (!DHOperationCurrent(DH_OP_SYMMETRIC_STREAM,epoch)) {
            cryptor_invalidate_locked(s);dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_POLICY_CHANGED);return;
        }
        if (result!=kCCSuccess || moved>available || (!out&&moved)) {
            cryptor_invalidate_locked(s);dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_ERROR);return;
        }
        if (moved>DH_CRYPTO_STREAM_CAP-cryptor_cost(s) || moved>DH_CRYPTO_FAMILY_CAP-gCryptorBytes) {
            cryptor_invalidate_locked(s);dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_BUDGET);return;
        }
        if (moved) { [s.accOut appendBytes:out length:moved];gCryptorBytes+=moved; }
        if (final) {
            e=[DHLogEntry new];e.category=DHCategorySymmetric;e.algorithm=[s.algoDesc stringByAppendingString:@" (streaming)"];
            e.operation=s.opDesc;e.key=s.key;e.iv=s.iv;e.input=[s.accIn copy];e.output=[s.accOut copy];
            cryptor_invalidate_locked(s); // retain bounded known metadata for a future successful Reset.
        }
    }
    if (e) { e.timestamp=DHTimestampNow();e.callStack=DHCallStackFiltered();
        if (DHOperationCurrent(DH_OP_SYMMETRIC_STREAM,epoch)) [[DHLogStore shared] append:e]; }
}
static void cryptor_reset(CCCryptorRef ref,const void *iv,CCCryptorStatus result) {
    cryptor_state_init();
    @synchronized(gCryptorLock) {
        NSValue *k=[NSValue valueWithPointer:ref];DHCryptorState *old=gCryptorStates[k];
        if (!old) { dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,dh_capture_operation_enabled(DH_OP_SYMMETRIC_STREAM)?DH_SKIP_UNTRACKED:DH_SKIP_DISABLED);return; }
        cryptor_invalidate_locked(old);
        if (result!=kCCSuccess) { dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_ERROR);return; }
        if (!dh_capture_operation_enabled(DH_OP_SYMMETRIC_STREAM)) {dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_DISABLED);return;}
        DHCryptorState *s=[DHCryptorState new];s.algoDesc=old.algoDesc;s.opDesc=old.opDesc;s.key=old.key;s.ivLen=old.ivLen;
        s.iv=cryptor_iv(iv,s.ivLen);s.accIn=[NSMutableData data];s.accOut=[NSMutableData data];s.active=YES;
        s.epoch=dh_capture_operation_epoch(DH_OP_SYMMETRIC_STREAM);
        if (!DHOperationCurrent(DH_OP_SYMMETRIC_STREAM,s.epoch)) {dh_capture_note_skipped(DH_OP_SYMMETRIC_STREAM,DH_SKIP_POLICY_CHANGED);return;}
        gCryptorBytes-=cryptor_cost(old);gCryptorStates[k]=s;gCryptorBytes+=cryptor_cost(s);
    }
}
// Avoid reading observer inputs on argument paths the real API rejects before
// consuming them (e.g. invalid key sizes or an undersized output buffer).
static BOOL cryptor_oneshot_arguments(CCOperation op,CCAlgorithm alg,CCOptions opts,const void *key,size_t keyLen,const void *in,size_t len,const void *out,size_t available,const size_t *moved,NSUInteger *maxOutput) {
    if ((op!=kCCEncrypt&&op!=kCCDecrypt) || !key || !moved || (!in&&len) || (!out&&available) || (opts&~(kCCOptionPKCS7Padding|kCCOptionECBMode))) return NO;
    BOOL valid=NO;NSUInteger block=8;
    switch(alg) {
        case kCCAlgorithmAES: valid=keyLen==kCCKeySizeAES128||keyLen==kCCKeySizeAES192||keyLen==kCCKeySizeAES256;block=16;break;
        case kCCAlgorithmDES: valid=keyLen==kCCKeySizeDES;break;
        case kCCAlgorithm3DES: valid=keyLen==kCCKeySize3DES;break;
        case kCCAlgorithmCAST: valid=keyLen>=kCCKeySizeMinCAST&&keyLen<=kCCKeySizeMaxCAST;break;
        case kCCAlgorithmRC2: valid=keyLen>=kCCKeySizeMinRC2&&keyLen<=kCCKeySizeMaxRC2;break;
        case kCCAlgorithmBlowfish: valid=keyLen>=kCCKeySizeMinBlowfish&&keyLen<=kCCKeySizeMaxBlowfish;break;
        case kCCAlgorithmRC4: valid=keyLen>=kCCKeySizeMinRC4&&keyLen<=kCCKeySizeMaxRC4;block=1;break;
        default:return NO;
    }
    if (!valid || len>DH_CRYPTO_STREAM_CAP) return NO;
    BOOL padded=block>1&&(opts&kCCOptionPKCS7Padding);
    if (block>1 && (!padded||op==kCCDecrypt) && len%block) return NO;
    *maxOutput=(padded&&op==kCCEncrypt)?(len/block+1)*block:len;
    return available>=*maxOutput && (out||!*maxOutput);
}
static BOOL cryptor_reserve_one(NSUInteger bytes) {
    cryptor_state_init();@synchronized(gCryptorLock) {
        if(bytes>DH_CRYPTO_FAMILY_CAP-gCryptorBytes)return NO;gCryptorBytes+=bytes;return YES;
    }
}
static void cryptor_release_one(NSUInteger bytes) {@synchronized(gCryptorLock){gCryptorBytes-=bytes;}}
static CCCryptorStatus (*orig_CCCrypt)(CCOperation,CCAlgorithm,CCOptions,const void *,size_t,const void *,const void *,size_t,void *,size_t,size_t *);
static CCCryptorStatus hooked_CCCrypt(CCOperation op,CCAlgorithm alg,CCOptions opts,const void *key,size_t keyLen,const void *iv,const void *in,size_t len,void *out,size_t available,size_t *moved) {
    if (dh_in_hook) return orig_CCCrypt(op,alg,opts,key,keyLen,iv,in,len,out,available,moved);
    NSData *keyCopy=nil,*ivCopy=nil,*input=nil;NSUInteger reserved=0,maxOutput=0;unsigned long long epoch=dh_capture_operation_epoch(DH_OP_SYMMETRIC_ONESHOT);
    CCMode mode=(opts&kCCOptionECBMode)?kCCModeECB:kCCModeCBC;CCPadding pad=(opts&kCCOptionPKCS7Padding)?ccPKCS7Padding:ccNoPadding;
    DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_ONESHOT,
        if (!dh_capture_operation_enabled(DH_OP_SYMMETRIC_ONESHOT)) dh_capture_note_skipped(DH_OP_SYMMETRIC_ONESHOT,DH_SKIP_DISABLED);
        else if (len>DH_CRYPTO_STREAM_CAP) dh_capture_note_skipped(DH_OP_SYMMETRIC_ONESHOT,DH_SKIP_BUDGET);
        else if (!cryptor_oneshot_arguments(op,alg,opts,key,keyLen,in,len,out,available,moved,&maxOutput)) dh_capture_note_skipped(DH_OP_SYMMETRIC_ONESHOT,DH_SKIP_ERROR);
        else if (len+maxOutput+keyLen+16>DH_CRYPTO_STREAM_CAP || !cryptor_reserve_one(len+maxOutput+keyLen+16)) dh_capture_note_skipped(DH_OP_SYMMETRIC_ONESHOT,DH_SKIP_BUDGET);
        else {reserved=len+maxOutput+keyLen+16;keyCopy=keyLen?[NSData dataWithBytes:key length:keyLen]:[NSData data];input=len?[NSData dataWithBytes:in length:len]:[NSData data];
            ivCopy=cryptor_iv(iv,(mode==kCCModeECB||alg==kCCAlgorithmRC4)?0:(alg==kCCAlgorithmAES?16:8));}
    );
    CCCryptorStatus status=orig_CCCrypt(op,alg,opts,key,keyLen,iv,in,len,out,available,moved);
    DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_ONESHOT,
        if (input && status==kCCSuccess && moved && *moved<=available && (out||!*moved) && DHOperationCurrent(DH_OP_SYMMETRIC_ONESHOT,epoch)) {
            if (*moved>DH_CRYPTO_STREAM_CAP) dh_capture_note_skipped(DH_OP_SYMMETRIC_ONESHOT,DH_SKIP_BUDGET);
            else {DHLogEntry *e=[DHLogEntry new];e.category=DHCategorySymmetric;e.algorithm=sym_full_name(alg,keyLen,mode,pad);e.operation=sym_op_name(op);
                e.key=keyCopy;e.iv=ivCopy;e.input=input;e.output=*moved?[NSData dataWithBytes:out length:*moved]:[NSData data];
                e.timestamp=DHTimestampNow();e.callStack=DHCallStackFiltered();if(DHOperationCurrent(DH_OP_SYMMETRIC_ONESHOT,epoch))[[DHLogStore shared]append:e];}
        }
    );
    if (reserved) {DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_ONESHOT,cryptor_release_one(reserved););}
    return status;
}
static CCCryptorStatus (*orig_CCCryptorCreate)(CCOperation,CCAlgorithm,CCOptions,const void *,size_t,const void *,CCCryptorRef *);
static CCCryptorStatus hooked_CCCryptorCreate(CCOperation op,CCAlgorithm alg,CCOptions opts,const void *key,size_t len,const void *iv,CCCryptorRef *ref) {
    CCCryptorStatus status=orig_CCCryptorCreate(op,alg,opts,key,len,iv,ref);
    if (!dh_in_hook && status==kCCSuccess && ref && *ref) { DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_STREAM,
        cryptor_begin(*ref,op,alg,(opts&kCCOptionECBMode)?kCCModeECB:kCCModeCBC,(opts&kCCOptionPKCS7Padding)?ccPKCS7Padding:ccNoPadding,key,len,iv);); }
    return status;
}
static CCCryptorStatus (*orig_CCCryptorCreateWithMode)(CCOperation,CCMode,CCAlgorithm,CCPadding,const void *,const void *,size_t,const void *,size_t,int,CCModeOptions,CCCryptorRef *);
static CCCryptorStatus hooked_CCCryptorCreateWithMode(CCOperation op,CCMode mode,CCAlgorithm alg,CCPadding pad,const void *iv,const void *key,size_t len,const void *tweak,size_t tweakLen,int rounds,CCModeOptions options,CCCryptorRef *ref) {
    CCCryptorStatus status=orig_CCCryptorCreateWithMode(op,mode,alg,pad,iv,key,len,tweak,tweakLen,rounds,options,ref);
    if (!dh_in_hook && status==kCCSuccess && ref && *ref) { DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_STREAM,cryptor_begin(*ref,op,alg,mode,pad,key,len,iv);); }
    return status;
}
static CCCryptorStatus (*orig_CCCryptorUpdate)(CCCryptorRef,const void *,size_t,void *,size_t,size_t *);
static CCCryptorStatus hooked_CCCryptorUpdate(CCCryptorRef ref,const void *in,size_t len,void *out,size_t available,size_t *moved) {
    if (dh_in_hook) return orig_CCCryptorUpdate(ref,in,len,out,available,moved);
    DHCryptorState *state=nil;DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_STREAM,state=cryptor_before(ref,in,len););
    CCCryptorStatus status=orig_CCCryptorUpdate(ref,in,len,out,available,moved);
    DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_STREAM,cryptor_after(ref,state,moved?status:kCCParamError,out,available,(status==kCCSuccess&&moved)?*moved:0,NO););return status;
}
static CCCryptorStatus (*orig_CCCryptorFinal)(CCCryptorRef,void *,size_t,size_t *);
static CCCryptorStatus hooked_CCCryptorFinal(CCCryptorRef ref,void *out,size_t available,size_t *moved) {
    if (dh_in_hook) return orig_CCCryptorFinal(ref,out,available,moved);
    DHCryptorState *state=nil;DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_STREAM,state=cryptor_before(ref,NULL,0););
    CCCryptorStatus status=orig_CCCryptorFinal(ref,out,available,moved);
    DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_STREAM,cryptor_after(ref,state,moved?status:kCCParamError,out,available,(status==kCCSuccess&&moved)?*moved:0,YES););return status;
}
static CCCryptorStatus (*orig_CCCryptorReset)(CCCryptorRef,const void *);
static CCCryptorStatus hooked_CCCryptorReset(CCCryptorRef ref,const void *iv) {
    CCCryptorStatus status=orig_CCCryptorReset(ref,iv);
    if (!dh_in_hook) { DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_STREAM,cryptor_reset(ref,iv,status);); }return status;
}
static CCCryptorStatus (*orig_CCCryptorRelease)(CCCryptorRef);
static CCCryptorStatus hooked_CCCryptorRelease(CCCryptorRef ref) {
    CCCryptorStatus status=orig_CCCryptorRelease(ref);
    if (!dh_in_hook) { DH_CRYPTO_OBSERVE(DH_OP_SYMMETRIC_STREAM,cryptor_state_init();@synchronized(gCryptorLock){cryptor_remove_locked([NSValue valueWithPointer:ref]);}); }return status;
}
NSDictionary *DHSymmetricRuntimeBindings(void) {
    return @{@"CCCrypt":@(orig_CCCrypt!=NULL),@"CCCryptorCreate":@(orig_CCCryptorCreate!=NULL),
        @"CCCryptorCreateWithMode":@(orig_CCCryptorCreateWithMode!=NULL),@"CCCryptorUpdate":@(orig_CCCryptorUpdate!=NULL),
        @"CCCryptorFinal":@(orig_CCCryptorFinal!=NULL),@"CCCryptorReset":@(orig_CCCryptorReset!=NULL),@"CCCryptorRelease":@(orig_CCCryptorRelease!=NULL)};
}

void dh_install_symmetric_hooks(void) {
    struct rebinding r[] = {
        {"CCCrypt",                 hooked_CCCrypt,                 (void **)&orig_CCCrypt},
        {"CCCryptorCreate",         hooked_CCCryptorCreate,         (void **)&orig_CCCryptorCreate},
        {"CCCryptorCreateWithMode", hooked_CCCryptorCreateWithMode, (void **)&orig_CCCryptorCreateWithMode},
        {"CCCryptorUpdate",         hooked_CCCryptorUpdate,         (void **)&orig_CCCryptorUpdate},
        {"CCCryptorFinal",          hooked_CCCryptorFinal,          (void **)&orig_CCCryptorFinal},
        {"CCCryptorReset",          hooked_CCCryptorReset,          (void **)&orig_CCCryptorReset},
        {"CCCryptorRelease",        hooked_CCCryptorRelease,        (void **)&orig_CCCryptorRelease},
    };
    DHRebindCaptureSymbols(r, sizeof(r)/sizeof(r[0]));
    dh_dlsym_register_rebindings(r, sizeof(r)/sizeof(r[0]));
    // 安装后自检(fail-loud): orig 仍为 NULL 即没挂上. CommonCrypto 注入时必已加载.
    for (size_t k = 0; k < sizeof(r)/sizeof(r[0]); k++)
        if (r[k].replaced && *(void **)r[k].replaced == NULL) dh_health_hook_fail(DH_DIAG_CRYPTO, r[k].name);
}
