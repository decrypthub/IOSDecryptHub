// Executes real typed wrappers, not fishhook installation or device integration.
#import <Foundation/Foundation.h>
#include <assert.h>
#include <unistd.h>
#include "../src/hooks/crypto/hook_hmac.m"
#include "../src/hooks/crypto/hook_symmetric.m"
static NSMutableArray<DHLogEntry *> *events;
static BOOL throwNext;
static unsigned hmacCalls,cryptCalls;
__thread int dh_in_hook;
@implementation DHLogEntry
@end
@implementation DHLogStore
+ (instancetype)shared {static DHLogStore *s;if(!s)s=[DHLogStore new];return s;}
- (void)append:(DHLogEntry *)e {if(throwNext){throwNext=NO;[NSException raise:@"ObserverFixture" format:@"expected observer exception"];}[events addObject:e];}
@end
NSString *DHCallStackFiltered(void){return @"fixture";}
NSString *DHTimestampNow(void){return @"fixture";}
int rebind_symbols(struct rebinding r[],size_t n){(void)r;(void)n;return 0;}
void dh_dlsym_register_rebindings(const struct rebinding *r,size_t n){(void)r;(void)n;}
void dh_health_hook_fail(int b,const char *s){(void)b;(void)s;}
void dh_diag_append(int b,const char *l,const char *m){(void)b;(void)l;(void)m;assert(!"hit-thread diagnostic disk logger must not be called");}
static void countHmac(CCHmacAlgorithm a,const void *k,size_t kl,const void *d,size_t dl,void *out){hmacCalls++;CCHmac(a,k,kl,d,dl,out);}
static CCCryptorStatus countCrypt(CCOperation op,CCAlgorithm a,CCOptions options,const void *key,size_t kl,const void *iv,const void *in,size_t n,void *out,size_t cap,size_t *moved){cryptCalls++;return CCCrypt(op,a,options,key,kl,iv,in,n,out,cap,moved);}
static NSData *bytes(const void *p,size_t n){return n?[NSData dataWithBytes:p length:n]:[NSData data];}
static NSData *text(NSString *s){return [s dataUsingEncoding:NSUTF8StringEncoding];}
static void event(NSData *input,NSData *output){assert(events.count==1);assert([events[0].input isEqual:input]);assert([events[0].output isEqual:output]);}
static void hmacOracle(const void *p,size_t n,unsigned char out[32]){CCHmac(kCCHmacAlgSHA256,"key",3,p,n,out);}
static NSData *aesOracle(const void *p,size_t n,const void *iv,CCOptions opts){NSMutableData *out=[NSMutableData dataWithLength:n+32];size_t moved=0;assert(CCCrypt(kCCEncrypt,kCCAlgorithmAES,opts,(unsigned char[16]){0},16,iv,p,n,out.mutableBytes,out.length,&moved)==kCCSuccess);out.length=moved;return out;}
static CCCryptorRef create(void){CCCryptorRef c=NULL;assert(hooked_CCCryptorCreate(kCCEncrypt,kCCAlgorithmAES,kCCOptionPKCS7Padding,(unsigned char[16]){0},16,(unsigned char[16]){0},&c)==kCCSuccess);return c;}
static NSData *finish(CCCryptorRef c,const void *p,size_t n){NSMutableData *out=[NSMutableData dataWithLength:n+32];size_t moved=0,total=0;assert(hooked_CCCryptorUpdate(c,p,n,out.mutableBytes,out.length,&moved)==kCCSuccess);total+=moved;assert(hooked_CCCryptorFinal(c,(char*)out.mutableBytes+total,out.length-total,&moved)==kCCSuccess);out.length=total+moved;return out;}
static void hmacStream(BOOL start,BOOL toggle,BOOL expect){[events removeAllObjects];dh_capture_set_operation(DH_OP_HMAC_STREAM,start);CCHmacContext c;unsigned char out[32],expected[32];hooked_CCHmacInit(&c,kCCHmacAlgSHA256,"key",3);hooked_CCHmacUpdate(&c,"a",1);if(toggle){dh_capture_set_operation(DH_OP_HMAC_STREAM,!start);if(start)dh_capture_set_operation(DH_OP_HMAC_STREAM,1);}hooked_CCHmacUpdate(&c,"bc",2);hooked_CCHmacFinal(&c,out);hmacOracle("abc",3,expected);assert(!memcmp(out,expected,32));assert(events.count==(expect?1u:0u));if(expect)event(text(@"abc"),bytes(out,32));}
int main(int argc,char **argv){assert(argc==2);@autoreleasepool{
 unlink(argv[1]);dh_capture_init();events=[NSMutableArray new];
 orig_CCHmac=countHmac;orig_CCHmacInit=CCHmacInit;orig_CCHmacUpdate=CCHmacUpdate;orig_CCHmacFinal=CCHmacFinal;
 orig_CCCrypt=countCrypt;orig_CCCryptorCreate=CCCryptorCreate;orig_CCCryptorCreateWithMode=CCCryptorCreateWithMode;orig_CCCryptorUpdate=CCCryptorUpdate;orig_CCCryptorFinal=CCCryptorFinal;orig_CCCryptorReset=CCCryptorReset;orig_CCCryptorRelease=CCCryptorRelease;
 unsigned char mac[32],expected[32];hmacOracle("abc",3,expected);hooked_CCHmac(kCCHmacAlgSHA256,"key",3,"abc",3,mac);assert(hmacCalls==1&&!memcmp(mac,expected,32));event(text(@"abc"),bytes(expected,32));
 [events removeAllObjects];dh_capture_set_operation(DH_OP_HMAC_ONESHOT,0);hooked_CCHmac(kCCHmacAlgSHA256,"key",3,"abc",3,mac);assert(hmacCalls==2&&events.count==0&&!memcmp(mac,expected,32));
 hmacStream(YES,NO,YES);hmacStream(NO,YES,NO);hmacStream(YES,YES,NO);hmacStream(YES,NO,YES);assert(!gHmacStates.count&&!gHmacBytes);
 [events removeAllObjects];CCHmacContext h;hooked_CCHmacInit(&h,kCCHmacAlgSHA256,"key",3);hooked_CCHmacUpdate(&h,"old",3);hooked_CCHmacInit(&h,kCCHmacAlgSHA256,"key",3);hooked_CCHmacUpdate(&h,"abc",3);hooked_CCHmacFinal(&h,mac);event(text(@"abc"),bytes(expected,32));
 [events removeAllObjects];hooked_CCHmacInit(&h,kCCHmacAlgSHA256,"key",3);int g[DH_CAP_SUB_COUNT],d[DH_DIGEST_COUNT],ops[DH_OPERATION_COUNT];dh_capture_copy_policy_v2(g,d,ops);g[DH_CAP_NETWORK]=0;(void)dh_capture_apply_policy_v2(g,d,ops);hooked_CCHmacUpdate(&h,"abc",3);hooked_CCHmacFinal(&h,mac);event(text(@"abc"),bytes(expected,32));
 [events removeAllObjects];hooked_CCHmacInit(&h,kCCHmacAlgSHA256,"key",3);hooked_CCHmacUpdate(&h,NULL,0);hooked_CCHmacFinal(&h,mac);hmacOracle(NULL,0,expected);event([NSData data],bytes(expected,32));
 [events removeAllObjects];dh_capture_set_operation(DH_OP_HMAC_ONESHOT,1);throwNext=YES;hooked_CCHmac(kCCHmacAlgSHA256,"key",3,"abc",3,mac);hmacOracle("abc",3,expected);assert(!dh_in_hook&&!memcmp(mac,expected,32)&&events.count==0);assert(dh_capture_skipped_count(DH_OP_HMAC_ONESHOT,DH_SKIP_ERROR)>0);
 ++dh_in_hook;hooked_CCHmac(kCCHmacAlgSHA256,"key",3,"abc",3,mac);--dh_in_hook;assert(events.count==0&&!memcmp(mac,expected,32));
 NSMutableData *huge=[NSMutableData dataWithLength:DH_CRYPTO_STREAM_CAP+1];unsigned long long budget=dh_capture_skipped_count(DH_OP_HMAC_STREAM,DH_SKIP_BUDGET);hooked_CCHmacInit(&h,kCCHmacAlgSHA256,"key",3);hooked_CCHmacUpdate(&h,huge.bytes,huge.length);hooked_CCHmacFinal(&h,mac);hmacOracle(huge.bytes,huge.length,expected);assert(!memcmp(mac,expected,32)&&!events.count&&!gHmacBytes);assert(dh_capture_skipped_count(DH_OP_HMAC_STREAM,DH_SKIP_BUDGET)>budget);
 CCHmacContext *many=calloc(DH_CRYPTO_CONTEXT_CAP+1,sizeof(*many));assert(many);for(int i=0;i<=DH_CRYPTO_CONTEXT_CAP;i++)hooked_CCHmacInit(&many[i],kCCHmacAlgSHA256,"key",3);assert(gHmacStates.count==DH_CRYPTO_CONTEXT_CAP);hooked_CCHmacFinal(&many[DH_CRYPTO_CONTEXT_CAP],mac);assert(!events.count);for(int i=0;i<DH_CRYPTO_CONTEXT_CAP;i++){hooked_CCHmacFinal(&many[i],mac);[events removeAllObjects];}free(many);assert(!gHmacStates.count&&!gHmacBytes);
 CCHmacContext family[6];NSMutableData *chunk=[NSMutableData dataWithLength:3*1024*1024];for(int i=0;i<6;i++){hooked_CCHmacInit(&family[i],kCCHmacAlgSHA256,"key",3);hooked_CCHmacUpdate(&family[i],chunk.bytes,chunk.length);}assert(gHmacBytes<=DH_CRYPTO_FAMILY_CAP&&gHmacStates.count==5);for(int i=0;i<6;i++){hooked_CCHmacFinal(&family[i],mac);[events removeAllObjects];}assert(!gHmacBytes);
 assert(hmac_reserve_one(DH_CRYPTO_FAMILY_CAP));budget=dh_capture_skipped_count(DH_OP_HMAC_ONESHOT,DH_SKIP_BUDGET);hooked_CCHmac(kCCHmacAlgSHA256,"key",3,"abc",3,mac);hmacOracle("abc",3,expected);assert(!memcmp(mac,expected,32)&&!events.count);assert(dh_capture_skipped_count(DH_OP_HMAC_ONESHOT,DH_SKIP_BUDGET)>budget);hmac_release_one(DH_CRYPTO_FAMILY_CAP);assert(!gHmacBytes);
 puts("PASS HMAC oneshot/stream independence, exact originals, empty/reinit, mid-toggle/init-off, unrelated policy, observer exception/reentry, stream/family/context budgets");
 unsigned char zero[16]={0},out[64]={0};size_t moved=0;NSData *oracle=aesOracle("abc",3,zero,kCCOptionPKCS7Padding);
 assert(hooked_CCCrypt(kCCEncrypt,kCCAlgorithmAES,kCCOptionPKCS7Padding,zero,16,zero,"abc",3,out,sizeof(out),&moved)==kCCSuccess&&cryptCalls==1);assert([bytes(out,moved)isEqual:oracle]);event(text(@"abc"),oracle);
 [events removeAllObjects];dh_capture_set_operation(DH_OP_SYMMETRIC_ONESHOT,0);assert(hooked_CCCrypt(kCCEncrypt,kCCAlgorithmAES,kCCOptionPKCS7Padding,zero,16,zero,"abc",3,out,sizeof(out),&moved)==kCCSuccess&&cryptCalls==2);assert(!events.count&&[bytes(out,moved)isEqual:oracle]);
 CCCryptorRef c=create();NSData *actual=finish(c,"abc",3);assert([actual isEqual:oracle]);event(text(@"abc"),oracle);assert(hooked_CCCryptorRelease(c)==kCCSuccess);[events removeAllObjects];
 dh_capture_set_operation(DH_OP_SYMMETRIC_ONESHOT,1);unsigned char inplace[64]="0123456789abcdef";NSData *plain=bytes(inplace,16);oracle=aesOracle(inplace,16,zero,0);assert(hooked_CCCrypt(kCCEncrypt,kCCAlgorithmAES,0,zero,16,zero,inplace,16,inplace,sizeof(inplace),&moved)==kCCSuccess);event(plain,oracle);assert([bytes(inplace,moved)isEqual:oracle]);[events removeAllObjects];
 assert(hooked_CCCryptorCreate(kCCEncrypt,kCCAlgorithmAES,0,zero,16,zero,&c)==kCCSuccess);memcpy(inplace,plain.bytes,16);assert(hooked_CCCryptorUpdate(c,inplace,16,inplace,sizeof(inplace),&moved)==kCCSuccess);NSData *block=bytes(inplace,moved);assert(hooked_CCCryptorFinal(c,out,sizeof(out),&moved)==kCCSuccess);assert(!moved);event(plain,oracle);assert([block isEqual:oracle]);hooked_CCCryptorRelease(c);[events removeAllObjects];
 c=create();size_t first=0;assert(hooked_CCCryptorUpdate(c,"a",1,out,sizeof(out),&first)==kCCSuccess);dh_capture_set_operation(DH_OP_SYMMETRIC_STREAM,0);dh_capture_set_operation(DH_OP_SYMMETRIC_STREAM,1);actual=finish(c,"bc",2);oracle=aesOracle("abc",3,zero,kCCOptionPKCS7Padding);assert([actual isEqual:oracle]&&!events.count);
 unsigned char iv2[16]={7};assert(hooked_CCCryptorReset(c,iv2)==kCCSuccess);actual=finish(c,"xyz",3);oracle=aesOracle("xyz",3,iv2,kCCOptionPKCS7Padding);event(text(@"xyz"),oracle);assert([actual isEqual:oracle]&&[events[0].iv isEqual:bytes(iv2,16)]);hooked_CCCryptorRelease(c);[events removeAllObjects];
 dh_capture_set_operation(DH_OP_SYMMETRIC_STREAM,0);c=create();dh_capture_set_operation(DH_OP_SYMMETRIC_STREAM,1);assert(hooked_CCCryptorReset(c,zero)==kCCSuccess);actual=finish(c,"abc",3);assert([actual isEqual:aesOracle("abc",3,zero,kCCOptionPKCS7Padding)]&&!events.count);hooked_CCCryptorRelease(c);
 c=create();assert(hooked_CCCryptorUpdate(c,"old",3,out,sizeof(out),&moved)==kCCSuccess);assert(hooked_CCCryptorReset(c,iv2)==kCCSuccess);actual=finish(c,"xyz",3);event(text(@"xyz"),oracle);assert([actual isEqual:oracle]);hooked_CCCryptorRelease(c);[events removeAllObjects];
 c=create();actual=finish(c,NULL,0);oracle=aesOracle(NULL,0,zero,kCCOptionPKCS7Padding);event([NSData data],oracle);assert([actual isEqual:oracle]);hooked_CCCryptorRelease(c);[events removeAllObjects];
 assert(hooked_CCCrypt(kCCEncrypt,kCCAlgorithmAES,kCCOptionPKCS7Padding,zero,16,zero,plain.bytes,16,out,0,&moved)==kCCBufferTooSmall);assert(!events.count);
 c=create();assert(hooked_CCCryptorUpdate(c,plain.bytes,16,out,0,&moved)==kCCBufferTooSmall);actual=finish(c,plain.bytes,16);assert([actual isEqual:aesOracle(plain.bytes,16,zero,kCCOptionPKCS7Padding)]&&!events.count);hooked_CCCryptorRelease(c);
 budget=dh_capture_skipped_count(DH_OP_SYMMETRIC_STREAM,DH_SKIP_BUDGET);c=create();actual=finish(c,huge.bytes,huge.length);assert([actual isEqual:aesOracle(huge.bytes,huge.length,zero,kCCOptionPKCS7Padding)]&&!events.count);assert(dh_capture_skipped_count(DH_OP_SYMMETRIC_STREAM,DH_SKIP_BUDGET)>budget);hooked_CCCryptorRelease(c);
 CCCryptorRef refs[DH_CRYPTO_CONTEXT_CAP+1];for(int i=0;i<=DH_CRYPTO_CONTEXT_CAP;i++)refs[i]=create();assert(gCryptorStates.count==DH_CRYPTO_CONTEXT_CAP);for(int i=0;i<=DH_CRYPTO_CONTEXT_CAP;i++)assert(hooked_CCCryptorRelease(refs[i])==kCCSuccess);assert(!gCryptorStates.count&&!gCryptorBytes&&!dh_in_hook);
 CCCryptorStatus expectedError=CCCrypt(kCCEncrypt,kCCAlgorithmAES,0,zero,1,zero,plain.bytes,16,out,sizeof(out),&moved);assert(expectedError!=kCCSuccess);assert(hooked_CCCrypt(kCCEncrypt,kCCAlgorithmAES,0,zero,1,zero,plain.bytes,16,out,sizeof(out),&moved)==expectedError);assert(!events.count);
 assert(hooked_CCCrypt(kCCEncrypt,kCCAlgorithmAES,0,zero,16,zero,(void*)1,16,out,0,&moved)==kCCBufferTooSmall);assert(!events.count);
 assert(cryptor_reserve_one(DH_CRYPTO_FAMILY_CAP));budget=dh_capture_skipped_count(DH_OP_SYMMETRIC_ONESHOT,DH_SKIP_BUDGET);assert(hooked_CCCrypt(kCCEncrypt,kCCAlgorithmAES,kCCOptionPKCS7Padding,zero,16,zero,"abc",3,out,sizeof(out),&moved)==kCCSuccess);assert(!events.count&&[bytes(out,moved)isEqual:aesOracle("abc",3,zero,kCCOptionPKCS7Padding)]);assert(dh_capture_skipped_count(DH_OP_SYMMETRIC_ONESHOT,DH_SKIP_BUDGET)>budget);cryptor_release_one(DH_CRYPTO_FAMILY_CAP);assert(!gCryptorBytes);
 puts("PASS symmetric independent leaves, exact originals/return codes, oneshot+stream in-place bytes, Reset lifecycle/unknown metadata, init-off/mid-toggle, empty/failure/budget/release");
 unlink(argv[1]);}return 0;}
