#import "dh_capture_schema.h"
#include "dh_capture.h"

NSArray<NSString *> *DHCaptureGroupKeys(void) {
    static NSArray *keys; static dispatch_once_t once;
    dispatch_once(&once, ^{ const char *names[] = DH_CAPTURE_SUB_NAMES; NSMutableArray *a = [NSMutableArray new];
        for (int i = 0; i < DH_CAP_SUB_COUNT; i++) [a addObject:@(names[i])]; keys = [a copy]; });
    return keys;
}

NSArray<NSString *> *DHCaptureDigestKeys(void) {
    static NSArray *keys; static dispatch_once_t once;
    dispatch_once(&once, ^{ const char *names[] = DH_CAPTURE_DIGEST_NAMES; NSMutableArray *a = [NSMutableArray new];
        for (int i = 0; i < DH_DIGEST_COUNT; i++) [a addObject:@(names[i])]; keys = [a copy]; });
    return keys;
}

static NSArray *methods(NSString *text) { return [text componentsSeparatedByString:@"|"]; }

NSArray<NSDictionary *> *DHCaptureCatalogue(void) {
    static NSArray *catalogue; static dispatch_once_t once;
    dispatch_once(&once, ^{
        NSArray *titles = @[@"摘要", @"HMAC", @"对称加密", @"非对称加密", @"密钥派生", @"文件打开", @"文件写入", @"文件读取", @"内存映射", @"文件删除", @"文件重命名", @"动态加载", @"动态符号", @"OpenSSL EVP", @"Keychain", @"环境探测", @"网络"];
        NSArray *bindings = @[@[], methods(@"CCHmac|CCHmacInit|CCHmacUpdate|CCHmacFinal"),
            methods(@"CCCrypt|CCCryptorCreate|CCCryptorCreateWithMode|CCCryptorUpdate|CCCryptorFinal|CCCryptorRelease"),
            methods(@"SecKeyCreateSignature|SecKeyVerifySignature|SecKeyCreateEncryptedData|SecKeyCreateDecryptedData|SecKeyEncrypt|SecKeyDecrypt|SecKeyRawSign|SecKeyRawVerify"),
            @[@"CCKeyDerivationPBKDF"], @[@"open"], @[@"write"], @[@"read", @"pread"], @[@"mmap"], @[@"unlink"], @[@"rename"], @[@"dlopen"], @[@"dlsym"],
            methods(@"EVP_EncryptInit_ex|EVP_DecryptInit_ex|EVP_CipherInit_ex|EVP_EncryptInit_ex2|EVP_DecryptInit_ex2|EVP_CipherInit_ex2|EVP_EncryptUpdate|EVP_DecryptUpdate|EVP_CipherUpdate|EVP_EncryptFinal_ex|EVP_DecryptFinal_ex|EVP_CipherFinal_ex|EVP_CIPHER_CTX_ctrl"),
            methods(@"SecItemAdd|SecItemCopyMatching|SecItemUpdate|SecItemDelete"),
            methods(@"ptrace|csops|sysctl|sysctlbyname|uname|getenv|stat|lstat|access|faccessat|fstatat"),
            methods(@"socket|connect|accept|getaddrinfo|send|sendto|sendmsg|recv|recvfrom|recvmsg|read|write|SSL_write|SSL_read|SSL_write_ex|SSL_read_ex|SSLWrite|SSLRead|nw_connection_send|nw_connection_receive|-[NSURLSession dataTaskWithRequest:completionHandler:]|-[NSURLSession dataTaskWithURL:completionHandler:]|-[NSURLSession uploadTaskWithRequest:fromData:completionHandler:]|-[NSURLSession dataTaskWithRequest:]|-[NSURLSession uploadTaskWithRequest:fromData:]|-[NSURLSession downloadTaskWithRequest:completionHandler:]|-[NSURLSession downloadTaskWithURL:completionHandler:]|-[NSURLSession downloadTaskWithResumeData:completionHandler:]|-[NSURLSession uploadTaskWithRequest:fromFile:completionHandler:]|-[NSURLSession uploadTaskWithRequest:fromFile:]|-[NSURLSessionTask resume]|-[NSMutableURLRequest setHTTPBody:]|-[NSURLSessionWebSocketTask sendMessage:completionHandler:]|-[NSURLSessionWebSocketTask receiveMessageWithCompletionHandler:]|-[NSURLSessionWebSocketTask sendPingWithPongReceiveHandler:]|+[NSURLConnection sendAsynchronousRequest:queue:completionHandler:]|+[NSURLConnection sendSynchronousRequest:returningResponse:error:]")];
        NSMutableArray *groups = [NSMutableArray new];
        [DHCaptureGroupKeys() enumerateObjectsUsingBlock:^(NSString *key, NSUInteger i, BOOL *stop) {
            (void)stop;
            NSMutableDictionary *row = [@{@"id":key, @"title":titles[i], @"methods":bindings[i], @"hotApply":@YES,
                @"bindingEvidence":@"declared"} mutableCopy];
            if ([key hasPrefix:@"FILE_"] || [key isEqual:@"NETWORK"]) row[@"dependencies"] = @[@"close"];
            if (i == DH_CAP_DIGEST) {
                NSMutableArray *leaves = [NSMutableArray new], *all = [NSMutableArray new];
                for (NSString *name in DHCaptureDigestKeys()) {
                    NSString *symbol = [@"CC_" stringByAppendingString:name];
                    NSArray *names = @[symbol, [symbol stringByAppendingString:@"_Init"], [symbol stringByAppendingString:@"_Update"], [symbol stringByAppendingString:@"_Final"]];
                    [leaves addObject:@{@"id":name, @"title":name, @"methods":names}]; [all addObjectsFromArray:names];
                }
                row[@"leaves"] = leaves; row[@"methods"] = all;
            }
            [groups addObject:row];
        }];
        catalogue = [groups copy];
    });
    return catalogue;
}

NSDictionary *DHCaptureDefaultPolicy(void) {
    NSMutableDictionary *groups = [NSMutableDictionary new], *digests = [NSMutableDictionary new];
    for (NSString *key in DHCaptureGroupKeys()) groups[key] = @YES;
    for (NSString *key in DHCaptureDigestKeys()) digests[key] = @YES;
    return @{@"schemaVersion":@1, @"groups":groups, @"digests":digests};
}

static NSDictionary *validateFlags(id value, NSArray *keys) {
    if (![value isKindOfClass:NSDictionary.class] || [value count] != keys.count) return nil;
    NSMutableDictionary *result = [NSMutableDictionary new];
    for (NSString *key in keys) {
        id flag = value[key];
        if (![flag isKindOfClass:NSNumber.class] || ([flag doubleValue] != 0 && [flag doubleValue] != 1)) return nil;
        result[key] = @([flag boolValue]);
    }
    return [result copy];
}

NSDictionary *DHCaptureValidatePolicy(id value) {
    if (![value isKindOfClass:NSDictionary.class] || [value count] != 3 ||
        ![value[@"schemaVersion"] isKindOfClass:NSNumber.class] ||
        CFGetTypeID((__bridge CFTypeRef)value[@"schemaVersion"]) == CFBooleanGetTypeID() ||
        ![value[@"schemaVersion"] isEqual:@1]) return nil;
    NSDictionary *groups = validateFlags(value[@"groups"], DHCaptureGroupKeys());
    NSDictionary *digests = validateFlags(value[@"digests"], DHCaptureDigestKeys());
    return groups && digests ? @{@"schemaVersion":@1, @"groups":groups, @"digests":digests} : nil;
}
