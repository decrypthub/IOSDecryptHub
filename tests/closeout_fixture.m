// Owned physical acceptance fixture. Never links/loads IDH itself.
// Its one exact access group cannot see another App's Keychain.
#import <UIKit/UIKit.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonCrypto.h>
#import <dlfcn.h>
#import <sys/utsname.h>
#import <sys/stat.h>
#import <errno.h>
#import <fcntl.h>
#import <sys/socket.h>
#import <sys/un.h>
#import <unistd.h>

static NSString *const fixtureID = @"org.decrypthub.idhcloseout.20261128";
#if IDH_CLOSEOUT_HELPER
static NSString *const fixtureService = @"org.decrypthub.closeout.authorized.148.20261128.01";
static NSString *const fixtureAccount = @"owned-explicit-20261128-01";
static NSString *const fixtureAccessGroup = @"host-default; no access-group override";
#else
static NSString *const fixtureService = @"org.decrypthub.idhcloseout.20261128.security";
static NSString *const fixtureAccount = @"owned-single-account-20261128";
static NSString *const fixtureAccessGroup = @"org.decrypthub.idhcloseout.20261128";
#endif
static NSString *const firstValue = @"IDH_CLOSEOUT_SECURITY_INITIAL_20261128";
static NSString *const secondValue = @"IDH_CLOSEOUT_SECURITY_UPDATED_20261128";

static NSDictionary *socketProbe(NSString *path) {
    int fd=socket(AF_UNIX,SOCK_STREAM,0);struct sockaddr_un addr={.sun_family=AF_UNIX};
    if(fd<0)return @{@"path":path,@"errno":@(errno),@"connected":@NO};
    struct timeval timeout={.tv_sec=1};setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    strlcpy(addr.sun_path,path.fileSystemRepresentation,sizeof(addr.sun_path));errno=0;
    int status=connect(fd,(void*)&addr,sizeof(addr));int error=errno;uid_t uid=9999;gid_t gid=9999;
    int peer=status==0?getpeereid(fd,&uid,&gid):-1;close(fd);
    return @{@"path":path,@"connected":@(status==0),@"errno":@(error),@"peerStatus":@(peer),@"peerUID":@(uid)};
}

static NSString *hex(NSData *data) {
    const unsigned char *bytes = data.bytes;
    NSMutableString *out = [NSMutableString new];
    for (NSUInteger i=0;i<data.length;i++) [out appendFormat:@"%02x",bytes[i]];
    return out;
}
static NSString *json(id value) {
    NSData *data=[NSJSONSerialization dataWithJSONObject:value options:NSJSONWritingSortedKeys error:NULL];
    return data?[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding]:@"{}";
}
static NSMutableDictionary *ownedQuery(void) {
    NSMutableDictionary *query=[@{(__bridge id)kSecClass:(__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService:fixtureService,(__bridge id)kSecAttrAccount:fixtureAccount,
        (__bridge id)kSecUseAuthenticationUI:(__bridge id)kSecUseAuthenticationUIFail} mutableCopy];
#if !IDH_CLOSEOUT_HELPER
    query[(__bridge id)kSecAttrAccessGroup]=fixtureID;
#endif
    return query;
}
static NSDictionary *ownedCopy(NSString *phase) {
    NSMutableDictionary *query=ownedQuery();
    query[(__bridge id)kSecReturnData]=@YES;
    query[(__bridge id)kSecMatchLimit]=(__bridge id)kSecMatchLimitOne;
    CFTypeRef result=NULL;OSStatus status=SecItemCopyMatching((__bridge CFDictionaryRef)query,&result);
    NSData *data=result && CFGetTypeID(result)==CFDataGetTypeID()?(__bridge NSData*)result:nil;
    NSDictionary *out=@{@"api":@"SecItemCopyMatching",@"phase":phase,@"status":@(status),
        @"outputHex":data?hex(data):@"",@"outputB64":data?[data base64EncodedStringWithOptions:0]:@"",
        @"outputBytes":@(data.length)};
    if(result)CFRelease(result);return out;
}

@interface IDHCloseoutFixture : NSObject
+ (NSString *)fixtureInfo;
+ (NSString *)runStage:(NSString *)stage;
+ (NSString *)runCrypto:(NSString *)input;
+ (NSString *)runFile:(NSString *)input;
+ (NSString *)runSystem:(NSString *)input;
+ (NSString *)runNetwork:(NSString *)url;
+ (NSString *)loadInstalledAgent;
+ (NSString *)runLeafCrypto:(NSString *)input;
@end
static NSMutableArray *observations;
static NSString *statePath(void) {
    return [NSHomeDirectory() stringByAppendingPathComponent:
        @"Library/Application Support/org.decrypthub.idhcloseout.20261128/state.json"];
}
static NSDictionary *identity(void) {
    struct utsname info={0};uname(&info);
    NSMutableDictionary *out=[@{@"fixture":fixtureID,@"bundleId":NSBundle.mainBundle.bundleIdentifier?:@"",
        @"pid":@(getpid()),@"uid":@(getuid()),@"gid":@(getgid()),@"machine":@(info.machine),
        @"home":NSHomeDirectory(),@"executable":NSBundle.mainBundle.executablePath?:@"",
        @"statePath":statePath(),@"service":fixtureService,@"account":fixtureAccount,
        @"accessGroup":fixtureAccessGroup,@"agentAutoload":@NO} mutableCopy];
    void *mg=dlopen("/usr/lib/libMobileGestalt.dylib",RTLD_LAZY|RTLD_LOCAL);
    if(mg){CFTypeRef (*answer)(CFStringRef)=dlsym(mg,"MGCopyAnswer");
        CFTypeRef value=answer?answer(CFSTR("UniqueDeviceID")):NULL;
        if(value && CFGetTypeID(value)==CFStringGetTypeID())out[@"uniqueDeviceID"]=(__bridge NSString*)value;
        if(value)CFRelease(value);dlclose(mg);}
    return out;
}
static NSString *record(NSDictionary *event) {
    @synchronized(IDHCloseoutFixture.class) {
        if(!observations)observations=[NSMutableArray new];
        NSMutableDictionary *entry=[event mutableCopy];entry[@"pid"]=@(getpid());
        entry[@"unixTime"]=@([NSDate.date timeIntervalSince1970]);[observations addObject:entry];
#if IDH_CLOSEOUT_HELPER
        // The authorized existing Demo's files are never written by the helper.
        entry[@"helperWritesFiles"]=@NO;return json(entry);
#else
        NSDictionary *state=@{@"identity":identity(),@"observations":observations};
        NSError *error=nil;NSString *directory=statePath().stringByDeletingLastPathComponent;
        BOOL dir=[NSFileManager.defaultManager createDirectoryAtPath:directory withIntermediateDirectories:YES attributes:nil error:&error];
        NSData *data=[json(state) dataUsingEncoding:NSUTF8StringEncoding];
        BOOL wrote=dir && [data writeToFile:statePath() options:NSDataWritingAtomic error:&error];
        NSMutableDictionary *result=[entry mutableCopy];result[@"stateWritten"]=@(wrote);
        if(error)result[@"writeError"]=error.localizedDescription;
        fprintf(stdout,"%s\n",json(result).UTF8String);fflush(stdout);return json(result);
#endif
    }
}
@implementation IDHCloseoutFixture
+ (NSString *)fixtureInfo { return json(identity()); }
+ (NSString *)loadInstalledAgent {
    // Explicit operator action only. A fresh OFF launch remains Agent-free.
    NSMutableArray *paths=[NSMutableArray arrayWithObjects:
        @"/var/jb/usr/lib/IOSDecryptHub/decrypt_helper.dylib",
        @"/usr/lib/IOSDecryptHub/decrypt_helper.dylib",nil];
    NSString *parent=NSBundle.mainBundle.executablePath.stringByDeletingLastPathComponent;
    for(int i=0;i<8 && parent.length>1;i++){
        [paths addObject:[parent stringByAppendingPathComponent:@"usr/lib/IOSDecryptHub/decrypt_helper.dylib"]];
        parent=parent.stringByDeletingLastPathComponent;
    }
    NSMutableArray *attempts=[NSMutableArray new];
    for(NSString *path in paths){
        dlerror();void *handle=dlopen(path.fileSystemRepresentation,RTLD_NOW|RTLD_GLOBAL);
        const char *error=dlerror();
        [attempts addObject:@{@"path":path,@"loaded":@(handle!=NULL),@"error":error?@(error):@""}];
        if(handle)return record(@{@"stage":@"explicit-agent-load",@"ok":@YES,@"attempts":attempts});
    }
    return record(@{@"stage":@"explicit-agent-load",@"ok":@NO,@"attempts":attempts});
}
+ (NSString *)runStage:(NSString *)stage {
    @synchronized(self) {
        NSMutableArray *calls=[NSMutableArray new];BOOL ok=NO;
        if([stage isEqual:@"seed"]){
            NSDictionary *before=ownedCopy(@"collision-guard");[calls addObject:before];
            // Never update/delete a pre-existing item to make the test green.
            if([before[@"status"] intValue]!=errSecItemNotFound)
                return record(@{@"stage":stage,@"ok":@NO,@"error":@"owned_item_not_absent",@"calls":calls});
            NSMutableDictionary *add=ownedQuery();[add removeObjectForKey:(__bridge id)kSecUseAuthenticationUI];
            NSData *input=[firstValue dataUsingEncoding:NSUTF8StringEncoding];
            add[(__bridge id)kSecValueData]=input;
            add[(__bridge id)kSecAttrAccessible]=(__bridge id)kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
            OSStatus status=SecItemAdd((__bridge CFDictionaryRef)add,NULL);
            [calls addObject:@{@"api":@"SecItemAdd",@"status":@(status),@"inputHex":hex(input),@"inputBytes":@(input.length)}];
            NSDictionary *copy=ownedCopy(@"initial");[calls addObject:copy];
            ok=status==errSecSuccess && [copy[@"status"] intValue]==errSecSuccess && [copy[@"outputHex"] isEqual:hex(input)];
        }else if([stage isEqual:@"update"]){
            NSData *input=[secondValue dataUsingEncoding:NSUTF8StringEncoding];
            NSDictionary *changes=@{(__bridge id)kSecValueData:input};
            OSStatus status=SecItemUpdate((__bridge CFDictionaryRef)ownedQuery(),(__bridge CFDictionaryRef)changes);
            [calls addObject:@{@"api":@"SecItemUpdate",@"status":@(status),@"inputHex":hex(input),@"inputBytes":@(input.length)}];
            NSDictionary *copy=ownedCopy(@"updated");[calls addObject:copy];
            ok=status==errSecSuccess && [copy[@"status"] intValue]==errSecSuccess && [copy[@"outputHex"] isEqual:hex(input)];
        }else if([stage isEqual:@"delete"]){
            OSStatus status=SecItemDelete((__bridge CFDictionaryRef)ownedQuery());
            [calls addObject:@{@"api":@"SecItemDelete",@"status":@(status)}];
            NSDictionary *after=ownedCopy(@"post-delete");[calls addObject:after];
            ok=status==errSecSuccess && [after[@"status"] intValue]==errSecItemNotFound;
        }else if([stage isEqual:@"absent"]){
            NSDictionary *after=ownedCopy(@"read-only-absence");[calls addObject:after];
            ok=[after[@"status"] intValue]==errSecItemNotFound;
        }else return record(@{@"stage":stage?:@"",@"ok":@NO,@"error":@"unknown_stage"});
        return record(@{@"stage":stage,@"ok":@(ok),@"service":fixtureService,@"account":fixtureAccount,
            @"accessGroup":fixtureAccessGroup,@"calls":calls});
    }
}
+ (NSString *)runCrypto:(NSString *)input {
    NSData *data=[input dataUsingEncoding:NSUTF8StringEncoding];unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(data.bytes,(CC_LONG)data.length,digest);
    const unsigned char key[16]="0123456789abcdef";const unsigned char iv[16]="fedcba9876543210";
    NSMutableData *encrypted=[NSMutableData dataWithLength:data.length+kCCBlockSizeAES128];size_t count=0;
    CCCryptorStatus status=CCCrypt(kCCEncrypt,kCCAlgorithmAES,kCCOptionPKCS7Padding,key,sizeof(key),iv,
        data.bytes,data.length,encrypted.mutableBytes,encrypted.length,&count);encrypted.length=count;
    return record(@{@"stage":@"crypto",@"inputHex":hex(data),@"md5Hex":hex([NSData dataWithBytes:digest length:sizeof(digest)]),
        @"aesStatus":@(status),@"aesKeyHex":hex([NSData dataWithBytes:key length:16]),
        @"aesIVHex":hex([NSData dataWithBytes:iv length:16]),@"aesHex":hex(encrypted),@"ok":@(status==kCCSuccess)});
}
+ (NSString *)runLeafCrypto:(NSString *)input {
    NSData *data=[input dataUsingEncoding:NSUTF8StringEncoding];
    unsigned char a[CC_SHA224_DIGEST_LENGTH],b[CC_SHA384_DIGEST_LENGTH],c[CC_SHA1_DIGEST_LENGTH];
    unsigned char stream224[CC_SHA224_DIGEST_LENGTH],hmac[CC_SHA256_DIGEST_LENGTH];
    CC_SHA224(data.bytes,(CC_LONG)data.length,a);CC_SHA384(data.bytes,(CC_LONG)data.length,b);
    CC_SHA1_CTX sha1;int s1=CC_SHA1_Init(&sha1);int s2=CC_SHA1_Update(&sha1,data.bytes,(CC_LONG)data.length);int s3=CC_SHA1_Final(c,&sha1);
    CC_SHA256_CTX sha224;int t1=CC_SHA224_Init(&sha224);int t2=CC_SHA224_Update(&sha224,data.bytes,(CC_LONG)data.length);int t3=CC_SHA224_Final(stream224,&sha224);
    NSData *key=[@"IDH_OWNED_HMAC_KEY" dataUsingEncoding:NSUTF8StringEncoding];
    CCHmacContext context;CCHmacInit(&context,kCCHmacAlgSHA256,key.bytes,key.length);
    CCHmacUpdate(&context,data.bytes,data.length);CCHmacFinal(&context,hmac);
    NSMutableDictionary *readiness=[NSMutableDictionary new];
    int (*originalReady)(const char *,int *)=dlsym(RTLD_DEFAULT,"dh_capture_original_ready");
    for(NSString *symbol in @[@"CC_SHA224",@"CC_SHA384",@"CC_SHA1_Init",@"CC_SHA1_Update",@"CC_SHA1_Final",
        @"CC_SHA224_Init",@"CC_SHA224_Update",@"CC_SHA224_Final",@"CCHmacInit",@"CCHmacUpdate",@"CCHmacFinal"]){
        int known=0;int ready=originalReady?originalReady(symbol.UTF8String,&known):0;
        readiness[symbol]=@{@"known":@(known),@"originalReady":@(ready)};
    }
    return record(@{@"stage":@"leaf-crypto",@"inputHex":hex(data),@"keyHex":hex(key),
        @"sha224Hex":hex([NSData dataWithBytes:a length:sizeof(a)]),@"sha384Hex":hex([NSData dataWithBytes:b length:sizeof(b)]),
        @"sha1Hex":hex([NSData dataWithBytes:c length:sizeof(c)]),@"sha224StreamHex":hex([NSData dataWithBytes:stream224 length:sizeof(stream224)]),
        @"hmacSHA256Hex":hex([NSData dataWithBytes:hmac length:sizeof(hmac)]),
        @"status":@[@(s1),@(s2),@(s3),@(t1),@(t2),@(t3)],@"ok":@(s1&&s2&&s3&&t1&&t2&&t3),
        @"originalReadiness":readiness,@"readinessIsNotImportCoverage":@YES});
}
+ (NSString *)runFile:(NSString *)input {
    NSString *path=[statePath().stringByDeletingLastPathComponent stringByAppendingPathComponent:@"owned-known-bytes.bin"];
    NSData *data=[input dataUsingEncoding:NSUTF8StringEncoding];FILE *file=fopen(path.fileSystemRepresentation,"wb");
    size_t written=file?fwrite(data.bytes,1,data.length,file):0;int closed=file?fclose(file):-1;
    NSData *restored=[NSData dataWithContentsOfFile:path];
    return record(@{@"stage":@"file",@"path":path,@"inputHex":hex(data),@"outputHex":hex(restored?:NSData.data),
        @"written":@(written),@"closeStatus":@(closed),@"ok":@(written==data.length && closed==0 && [restored isEqual:data])});
}
+ (NSString *)runSystem:(NSString *)input {
    struct utsname info={0};int status=uname(&info);
    NSMutableArray *probes=[NSMutableArray new];
    NSMutableArray *paths=[NSMutableArray arrayWithObjects:@"/private/var/db/idhjd-v1/disabled",@"/private/var/run/idhjd-v1.sock",nil];
    NSString *parent=NSBundle.mainBundle.executablePath.stringByDeletingLastPathComponent;
    for(int i=0;i<8 && parent.length>1;i++){
        [paths addObject:[parent stringByAppendingPathComponent:@"rootfs/private/var/db/idhjd-v1/disabled"]];
        parent=parent.stringByDeletingLastPathComponent;
    }
    for(NSString *path in paths){struct stat st={0};errno=0;int result=lstat(path.fileSystemRepresentation,&st);int error=errno;
        [probes addObject:@{@"path":path,@"lstat":@(result),@"errno":@(error),@"uid":@(st.st_uid),@"mode":@(st.st_mode)}];}
    BOOL (*modeEnabled)(void)=dlsym(RTLD_DEFAULT,"IDHSessionModeEnabled");
    NSString *(*generation)(void)=dlsym(RTLD_DEFAULT,"DHProcessGeneration");
    NSString *grantPath=[statePath().stringByDeletingLastPathComponent stringByAppendingPathComponent:@"ipc-grant-probe-01.json"];
    int grantFD=open(grantPath.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW);
    struct stat grantStat={0};NSMutableData *grantBytes=nil;
    if(grantFD>=0 && fstat(grantFD,&grantStat)==0 && S_ISREG(grantStat.st_mode) && grantStat.st_uid==0 && !(grantStat.st_mode&022) && grantStat.st_size>0 && grantStat.st_size<16384){
        grantBytes=[NSMutableData dataWithLength:(NSUInteger)grantStat.st_size];
        if(read(grantFD,grantBytes.mutableBytes,grantBytes.length)!=(ssize_t)grantBytes.length)grantBytes=nil;
    }
    if(grantFD>=0)close(grantFD);
    NSDictionary *grant=grantBytes?[NSJSONSerialization JSONObjectWithData:grantBytes options:0 error:NULL]:nil;
    int64_t (*consume)(const char*)=dlsym(RTLD_DEFAULT,"sandbox_extension_consume");
    int (*release)(int64_t)=dlsym(RTLD_DEFAULT,"sandbox_extension_release");
    NSString *token=[grant isKindOfClass:NSDictionary.class] && [grant[@"path"] isEqual:@"/private/var/run/idhjd-v1.sock"] && [grant[@"token"] isKindOfClass:NSString.class]?grant[@"token"]:nil;
    errno=0;int64_t handle=token.length && consume?consume(token.UTF8String):-1;int consumeError=errno;
    NSArray *sockets=@[socketProbe(@"/private/var/run/idhjd-v1.sock"),socketProbe([NSHomeDirectory() stringByAppendingPathComponent:@".idh3/s"])];
    int releaseResult=handle>=0 && release?release(handle):-1;
    return record(@{@"stage":@"system",@"tag":input?:@"",@"unameStatus":@(status),@"machine":@(info.machine),
        @"release":@(info.release),@"pid":@(getpid()),@"ok":@(status==0),@"pathProbes":probes,
        @"socketProbes":sockets,@"ipcGrantProbe":@{@"readBytes":@(grantBytes.length),@"uid":@(grantStat.st_uid),@"tokenChars":@(token.length),@"consumeAvailable":@(consume!=NULL),@"consumed":@(handle>=0),@"consumeErrno":@(consumeError),@"releaseResult":@(releaseResult)},
        @"modeFunctionAvailable":@(modeEnabled!=NULL),@"modeEnabled":@(modeEnabled?modeEnabled():NO),
        @"actualAgentGeneration":generation?generation():@""});
}
+ (NSString *)runNetwork:(NSString *)url {
    NSURL *target=[NSURL URLWithString:url];
    // Explicit own HTTP(S) endpoint supplied by the physical operator, no scanning.
    if(!target.host.length || ![@[@"http",@"https"] containsObject:target.scheme])return record(@{@"stage":@"network",@"ok":@NO,@"error":@"invalid_url"});
    NSMutableURLRequest *request=[NSMutableURLRequest requestWithURL:target cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:8];
    request.HTTPMethod=@"POST";request.HTTPBody=[@"IDH_CLOSEOUT_OWNED_NETWORK_20261128" dataUsingEncoding:NSUTF8StringEncoding];
    [request setValue:@"application/octet-stream" forHTTPHeaderField:@"Content-Type"];
    [[[NSURLSession sharedSession] dataTaskWithRequest:request completionHandler:^(NSData *body,NSURLResponse *response,NSError *error){
        record(@{@"stage":@"network-complete",@"url":url,@"status":@([(NSHTTPURLResponse*)response statusCode]),
            @"bodyHex":hex(body?:NSData.data),@"error":error.localizedDescription?:@"",@"ok":@(!error)});
    }] resume];
    return record(@{@"stage":@"network-start",@"url":url,@"inputHex":hex(request.HTTPBody),@"ok":@YES});
}
@end

#if !IDH_CLOSEOUT_HELPER
@interface IDHCloseoutApp : UIResponder <UIApplicationDelegate>
@property(nonatomic) UIWindow *window;
@property(nonatomic) UITextView *status;
@end
@implementation IDHCloseoutApp
- (void)refresh { self.status.text=[IDHCloseoutFixture fixtureInfo]; }
- (BOOL)application:(__unused UIApplication*)application didFinishLaunchingWithOptions:(__unused NSDictionary*)options {
    self.window=[[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];UIViewController *vc=[UIViewController new];
    vc.view.backgroundColor=UIColor.systemBackgroundColor;self.status=[[UITextView alloc] initWithFrame:CGRectInset(UIScreen.mainScreen.bounds,12,60)];
    self.status.editable=NO;self.status.font=[UIFont monospacedSystemFontOfSize:13 weight:UIFontWeightRegular];
    [vc.view addSubview:self.status];self.window.rootViewController=vc;[self.window makeKeyAndVisible];
    record(@{@"stage":@"launch",@"ok":@YES});[self refresh];return YES;
}
- (BOOL)application:(__unused UIApplication*)application openURL:(NSURL*)url options:(__unused NSDictionary*)options {
    NSString *value=@"";for(NSURLQueryItem *item in [NSURLComponents componentsWithURL:url resolvingAgainstBaseURL:NO].queryItems)if([item.name isEqual:@"value"])value=item.value?:@"";
    if([url.host isEqual:@"stage"])self.status.text=[IDHCloseoutFixture runStage:value];
    else if([url.host isEqual:@"load-agent"])self.status.text=[IDHCloseoutFixture loadInstalledAgent];
    else if([url.host isEqual:@"crypto"])self.status.text=[IDHCloseoutFixture runCrypto:value];
    else if([url.host isEqual:@"leaf"])self.status.text=[IDHCloseoutFixture runLeafCrypto:value];
    else if([url.host isEqual:@"file"])self.status.text=[IDHCloseoutFixture runFile:value];
    else if([url.host isEqual:@"system"])self.status.text=[IDHCloseoutFixture runSystem:value];
    else if([url.host isEqual:@"network"])self.status.text=[IDHCloseoutFixture runNetwork:value];
    else [self refresh];return YES;
}
@end
int main(int argc,char **argv){@autoreleasepool{return UIApplicationMain(argc,argv,nil,NSStringFromClass(IDHCloseoutApp.class));}}
#endif
