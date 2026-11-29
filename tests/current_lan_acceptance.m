// Explicit owned-host acceptance only; no constructor, injection, entitlements or persistent keys.
#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonCrypto.h>
#include <sys/utsname.h>
#include <sys/stat.h>
#include <unistd.h>
#include <errno.h>

static NSString *j(id value) { return [[NSString alloc] initWithData:[NSJSONSerialization dataWithJSONObject:value options:NSJSONWritingSortedKeys error:NULL] encoding:NSUTF8StringEncoding]; }
static NSString *hx(NSData *data) { NSMutableString *s=[NSMutableString new];const unsigned char *p=data.bytes;for(NSUInteger i=0;i<data.length;i++)[s appendFormat:@"%02x",p[i]];return s; }
static NSString *b64(NSData *data) { return [data base64EncodedStringWithOptions:0]?:@""; }
static NSString *sha(NSData *data) { unsigned char d[32];CC_SHA256(data.bytes,(CC_LONG)data.length,d);return hx([NSData dataWithBytes:d length:32]); }
@interface IDHCurrentLANAcceptance20261129 : NSObject
+ (NSString *)identity;
+ (NSString *)fileRoundTrip:(NSString *)input;
+ (NSString *)rsaRoundTrip:(NSString *)input;
+ (NSString *)largePayload:(NSString *)tag;
+ (NSString *)systemProbe:(NSString *)tag;
@end
@implementation IDHCurrentLANAcceptance20261129
+ (NSString *)identity { return j(@{@"uid":@(getuid()),@"gid":@(getgid()),@"pid":@(getpid()),@"bundleId":NSBundle.mainBundle.bundleIdentifier?:@"",@"home":NSHomeDirectory(),@"tmp":NSTemporaryDirectory(),@"keysPersistent":@NO}); }
+ (NSString *)fileRoundTrip:(NSString *)input {
    NSString *dir=[NSTemporaryDirectory() stringByAppendingPathComponent:[@"IDH-LAN-20261129-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    NSError *error=nil;BOOL made=[NSFileManager.defaultManager createDirectoryAtPath:dir withIntermediateDirectories:NO attributes:nil error:&error];
    NSData *data=[input dataUsingEncoding:NSUTF8StringEncoding];NSString *path=[dir stringByAppendingPathComponent:@"owned-roundtrip.bin"];
    errno=0;FILE *f=made?fopen(path.fileSystemRepresentation,"wb"):NULL;int openError=errno;
    size_t written=f?fwrite(data.bytes,1,data.length,f):0;int closeStatus=f?fclose(f):-1;
    NSMutableData *read=[NSMutableData dataWithLength:data.length];f=fopen(path.fileSystemRepresentation,"rb");size_t received=f?fread(read.mutableBytes,1,read.length,f):0;if(f)fclose(f);read.length=received;
    NSString *missing=[dir stringByAppendingPathComponent:@"intentionally-absent.bin"];errno=0;f=fopen(missing.fileSystemRepresentation,"rb");int missingError=errno;if(f)fclose(f);
    return j(@{@"stage":@"file",@"ok":@(made&&written==data.length&&closeStatus==0&&[read isEqual:data]&&f==NULL&&missingError==ENOENT),@"path":path,@"missingPath":missing,@"inputHex":hx(data),@"outputHex":hx(read),@"written":@(written),@"read":@(received),@"openErrno":@(openError),@"missingErrno":@(missingError),@"error":error.localizedDescription?:@""});
}
+ (NSString *)rsaRoundTrip:(NSString *)input {
    NSDictionary *attrs=@{(__bridge id)kSecAttrKeyType:(__bridge id)kSecAttrKeyTypeRSA,(__bridge id)kSecAttrKeySizeInBits:@2048,(__bridge id)kSecAttrIsPermanent:@NO};
    CFErrorRef e=NULL;SecKeyRef priv=SecKeyCreateRandomKey((__bridge CFDictionaryRef)attrs,&e);if(!priv){NSString *message=[(__bridge NSError*)e description]?:@"key generation failed";if(e)CFRelease(e);return j(@{@"ok":@NO,@"error":message});}
    SecKeyRef pub=SecKeyCopyPublicKey(priv);NSData *data=[input dataUsingEncoding:NSUTF8StringEncoding];
    NSData *privateDER=CFBridgingRelease(SecKeyCopyExternalRepresentation(priv,NULL));NSData *publicDER=CFBridgingRelease(SecKeyCopyExternalRepresentation(pub,NULL));
    NSData *signature=CFBridgingRelease(SecKeyCreateSignature(priv,kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,(__bridge CFDataRef)data,NULL));
    BOOL verified=signature&&SecKeyVerifySignature(pub,kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,(__bridge CFDataRef)data,(__bridge CFDataRef)signature,NULL);
    NSMutableData *bad=[signature mutableCopy];if(bad.length)((unsigned char*)bad.mutableBytes)[bad.length-1]^=1;
    BOOL rejected=bad&&!SecKeyVerifySignature(pub,kSecKeyAlgorithmRSASignatureMessagePKCS1v15SHA256,(__bridge CFDataRef)data,(__bridge CFDataRef)bad,NULL);
    NSData *cipher=CFBridgingRelease(SecKeyCreateEncryptedData(pub,kSecKeyAlgorithmRSAEncryptionPKCS1,(__bridge CFDataRef)data,NULL));
    NSData *clear=cipher?CFBridgingRelease(SecKeyCreateDecryptedData(priv,kSecKeyAlgorithmRSAEncryptionPKCS1,(__bridge CFDataRef)cipher,NULL)):nil;
    CFErrorRef tooLongError=NULL;NSData *oversized=[NSMutableData dataWithLength:512];NSData *invalid=CFBridgingRelease(SecKeyCreateEncryptedData(pub,kSecKeyAlgorithmRSAEncryptionPKCS1,(__bridge CFDataRef)oversized,&tooLongError));
    NSInteger invalidCode=tooLongError?CFErrorGetCode(tooLongError):0;if(tooLongError)CFRelease(tooLongError);
    NSDictionary *result=@{@"stage":@"rsa",@"ok":@(verified&&rejected&&[clear isEqual:data]&&invalid==nil&&invalidCode!=0),@"inputB64":b64(data),@"privateDERB64":b64(privateDER),@"publicDERB64":b64(publicDER),@"signatureB64":b64(signature),@"cipherB64":b64(cipher),@"clearB64":b64(clear),@"verified":@(verified),@"badSignatureRejected":@(rejected),@"oversizeRejected":@(invalid==nil),@"oversizeError":@(invalidCode),@"keysPersistent":@NO};
    CFRelease(pub);CFRelease(priv);return j(result);
}
+ (NSString *)largePayload:(NSString *)tag {
    NSMutableData *input=[NSMutableData dataWithLength:131072];for(NSUInteger i=0;i<input.length;i++)((unsigned char*)input.mutableBytes)[i]=(unsigned char)((i*37+11)&255);
    NSData *key=[@"IDH_OWNED_LARGE_KEY_20261129" dataUsingEncoding:NSUTF8StringEncoding];unsigned char h[32];CCHmac(kCCHmacAlgSHA256,key.bytes,key.length,input.bytes,input.length,h);
    return j(@{@"stage":@"large",@"tag":tag?:@"",@"length":@(input.length),@"prefixHex":hx([input subdataWithRange:NSMakeRange(0,64)]),@"sha256":sha(input),@"hmacSHA256":hx([NSData dataWithBytes:h length:32]),@"keyHex":hx(key),@"ok":@YES});
}
+ (NSString *)systemProbe:(NSString *)tag {
    struct utsname u={0};int status=uname(&u);NSString *absent=[NSTemporaryDirectory() stringByAppendingPathComponent:[@"IDH-ABSENT-" stringByAppendingString:NSUUID.UUID.UUIDString]];struct stat st;errno=0;int result=lstat(absent.fileSystemRepresentation,&st);int code=errno;
    return j(@{@"stage":@"system",@"tag":tag?:@"",@"pid":@(getpid()),@"uid":@(getuid()),@"unameStatus":@(status),@"machine":@(u.machine),@"absentPath":absent,@"lstat":@(result),@"errno":@(code),@"ok":@(status==0&&result==-1&&code==ENOENT)});
}
@end
