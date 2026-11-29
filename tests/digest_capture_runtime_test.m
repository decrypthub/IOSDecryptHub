// Executes the real typed wrapper bodies against CommonCrypto. This does not certify fishhook installation.
#import <Foundation/Foundation.h>
#include <assert.h>
#include <unistd.h>
#include "../src/hooks/crypto/hook_digest.m"

static NSMutableArray<DHLogEntry *> *events;
@implementation DHLogEntry
@end
@implementation DHLogStore
+ (instancetype)shared { static DHLogStore *s; if (!s) s = [DHLogStore new]; return s; }
- (void)append:(DHLogEntry *)entry { [events addObject:entry]; }
@end
NSString *DHCallStackFiltered(void) { return @"fixture-stack"; }
NSString *DHTimestampNow(void) { return @"fixture-time"; }
int rebind_symbols(struct rebinding r[], size_t n) { (void)r; (void)n; return 0; }
void dh_dlsym_register_rebindings(const struct rebinding *r, size_t n) { (void)r; (void)n; }
void dh_health_hook_fail(int board, const char *symbol) { (void)board; (void)symbol; }

static void stream(BOOL enabledAtStart, BOOL toggleMidway, BOOL expectEvent) {
    [events removeAllObjects];
    dh_capture_set_digest(DH_DIGEST_MD5, enabledAtStart);
    CC_MD5_CTX ctx;
    unsigned char actual[CC_MD5_DIGEST_LENGTH], expected[CC_MD5_DIGEST_LENGTH];
    assert(hooked_CC_MD5_Init(&ctx));
    assert(hooked_CC_MD5_Update(&ctx, "a", 1));
    if (toggleMidway) {
        dh_capture_set_digest(DH_DIGEST_MD5, !enabledAtStart);
        if (enabledAtStart) dh_capture_set_digest(DH_DIGEST_MD5, 1);
    }
    assert(hooked_CC_MD5_Update(&ctx, "bc", 2));
    assert(hooked_CC_MD5_Final(actual, &ctx));
    CC_MD5("abc", 3, expected);
    assert(!memcmp(actual, expected, sizeof(actual)));
    assert(events.count == (expectEvent ? 1u : 0u));
    if (expectEvent) assert([events[0].input isEqualToData:[@"abc" dataUsingEncoding:NSUTF8StringEncoding]]);
}

int main(int argc, char **argv) {
    assert(argc == 2);
    @autoreleasepool {
        unlink(argv[1]); dh_capture_init(); events = [NSMutableArray new];
        orig_CC_MD5 = CC_MD5; orig_CC_SHA256 = CC_SHA256;
        orig_CC_MD5_Init = CC_MD5_Init; orig_CC_MD5_Update = CC_MD5_Update; orig_CC_MD5_Final = CC_MD5_Final;
        NSDictionary *bindings=DHDigestRuntimeBindings();assert(bindings.count==32);
        for (NSNumber *flag in bindings.allValues) assert(CFGetTypeID((__bridge CFTypeRef)flag)==CFBooleanGetTypeID());
        assert([bindings[@"CC_MD5"] boolValue] && [bindings[@"CC_SHA256"] boolValue] && ![bindings[@"CC_MD2"] boolValue]);
        unsigned char md5[CC_MD5_DIGEST_LENGTH], expectedMD5[CC_MD5_DIGEST_LENGTH];
        unsigned char sha[CC_SHA256_DIGEST_LENGTH], expectedSHA[CC_SHA256_DIGEST_LENGTH];
        hooked_CC_MD5("abc", 3, md5); CC_MD5("abc", 3, expectedMD5);
        assert(!memcmp(md5, expectedMD5, sizeof(md5)) && events.count == 1);
        [events removeAllObjects]; dh_capture_set_digest(DH_DIGEST_MD5, 0);
        hooked_CC_MD5("abc", 3, md5);
        assert(!memcmp(md5, expectedMD5, sizeof(md5)) && events.count == 0);
        hooked_CC_SHA256("abc", 3, sha); CC_SHA256("abc", 3, expectedSHA);
        assert(!memcmp(sha, expectedSHA, sizeof(sha)) && events.count == 1);
        assert([events[0].algorithm isEqualToString:@"SHA256"]);
        stream(YES, NO, YES);   // Full ordinary lifecycle.
        stream(NO, YES, NO);    // Enabling midway must not fabricate complete input.
        stream(YES, YES, NO);   // Closing/reopening invalidates an in-flight context.
        stream(YES, NO, YES);   // Next fresh Init recovers normally.
        assert(gCtxBuffers.count == 0);
        unlink(argv[1]);
        puts("PASS original digest bytes, independent leaves, complete stream and policy-change boundaries");
    }
    return 0;
}
