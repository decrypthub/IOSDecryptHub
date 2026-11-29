#import "idh_container_transport.h"
#import "../src/session/idh_session_ipc.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "idh_container_bind.h"

static const char *endpointName = "s";
static BOOL sameSocket(struct stat *a, struct stat *b) {
    return S_ISSOCK(a->st_mode) && a->st_uid == 0 && a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}
static const char markerName[]=".owner";
static const char markerValue[]="idh.container-transport/3\n";
static BOOL ownedDirectory(int dir) {
    struct stat info;
    if(fstat(dir,&info)!=0 || info.st_uid!=0 || (info.st_mode&0777)!=0755)return NO;
    int fd=openat(dir,markerName,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return NO;
    char bytes[sizeof(markerValue)]={0};
    BOOL ok=fstat(fd,&info)==0 && S_ISREG(info.st_mode) && info.st_uid==0 &&
        (info.st_mode&0777)==0600 && info.st_size==(off_t)(sizeof(markerValue)-1) &&
        pread(fd,bytes,sizeof(markerValue)-1,0)==(ssize_t)(sizeof(markerValue)-1) &&
        memcmp(bytes,markerValue,sizeof(markerValue)-1)==0;
    close(fd);return ok;
}
// Create/fchmod/mark under the root-controlled state directory, never under
// App-controlled HOME. Publish the known inode with atomic no-replace rename.
static int endpointDirectory(NSString *home, BOOL create) {
    int homeFD=open(home.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(homeFD<0)return -1;
    struct stat info;
    if(fstat(homeFD,&info)!=0 || info.st_uid!=501){close(homeFD);return -1;}
    int dir=openat(homeFD,".idh3",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(dir>=0){
        close(homeFD);
        if(ownedDirectory(dir))return dir;
        close(dir);errno=EPERM;return -1;
    }
    if(!create || errno!=ENOENT){close(homeFD);return -1;}
    int state=open(IDHSessionStateDirectory.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(state<0){close(homeFD);return -1;}
    if(fstat(state,&info)!=0 || info.st_uid!=0 || (info.st_mode&022)){
        close(state);close(homeFD);errno=EPERM;return -1;
    }
    NSString *name=[@".endpoint-" stringByAppendingString:NSUUID.UUID.UUIDString];
    const char *component=name.fileSystemRepresentation;
    BOOL made=mkdirat(state,component,0700)==0;
    if(made)dir=openat(state,component,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    BOOL ok=made && dir>=0 && fstat(dir,&info)==0 && info.st_uid==0 && fchmod(dir,0755)==0;
    if(ok){
        int marker=openat(dir,markerName,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        ok=marker>=0;
        if(marker>=0){
            ok=write(marker,markerValue,sizeof(markerValue)-1)==(ssize_t)(sizeof(markerValue)-1) && fsync(marker)==0;
            close(marker);
        }
    }
    if(ok)ok=renameatx_np(state,component,homeFD,".idh3",RENAME_EXCL)==0;
    int error=errno;
    if(!ok && made){
        if(dir>=0)unlinkat(dir,markerName,0);
        unlinkat(state,component,AT_REMOVEDIR);
    }
    close(state);close(homeFD);
    if(ok)return dir; // Hold the exact published inode, even if App renames its parent entry.
    if(dir>=0)close(dir);
    errno=error;return -1;
}
static BOOL unpublish(int dir, struct stat *listener) {
    struct stat directory;
    if(fstat(dir,&directory)==0 && directory.st_nlink==0)return YES; // OS already removed this container inode.
    if(!ownedDirectory(dir))return NO;
    struct stat old;BOOL ok=NO;
    if(fstatat(dir,endpointName,&old,AT_SYMLINK_NOFOLLOW)!=0)ok=errno==ENOENT;
    else if(sameSocket(&old,listener))ok=unlinkat(dir,endpointName,0)==0;
    return ok;
}

@interface IDHContainerEndpoint : NSObject
@property(nonatomic) int directory;
@property(nonatomic,copy) NSString *bundle;
@property(nonatomic) struct stat identity;
@property(nonatomic,strong) dispatch_source_t source;
@end
@implementation IDHContainerEndpoint
- (instancetype)init { if((self=[super init]))_directory=-1;return self; }
- (void)dealloc { if(_source)dispatch_source_cancel(_source);if(_directory>=0)close(_directory); }
@end

static NSLock *transportLock;
static NSSet *requestedScope;
static NSArray<NSString *> *requestedBundles;
static IDHContainerListenerFactory requestedFactory;
static uint64_t requestedGeneration;
static BOOL transportRunning;
static BOOL generationCurrent(uint64_t generation) {
    [transportLock lock];BOOL current=generation==requestedGeneration;[transportLock unlock];return current;
}
static BOOL retireEndpoint(IDHContainerEndpoint *record) {
    if(record.source)dispatch_source_cancel(record.source);
    struct stat identity=record.identity;return unpublish(record.directory,&identity);
}
static IDHContainerEndpoint *publish(NSString *home,NSString *bundle,IDHContainerEndpoint *existing,
                                    IDHContainerListenerFactory factory,uint64_t generation) {
    int dir=endpointDirectory(home,YES);
    if(dir<0)return nil;
    struct stat old;
    if(existing && !dispatch_source_testcancel(existing.source)) {
        struct stat a,b;
        if(fstat(existing.directory,&a)==0 && fstat(dir,&b)==0 && a.st_dev==b.st_dev && a.st_ino==b.st_ino &&
           fstatat(dir,endpointName,&old,AT_SYMLINK_NOFOLLOW)==0 && old.st_dev==existing.identity.st_dev && old.st_ino==existing.identity.st_ino && S_ISSOCK(old.st_mode) && old.st_uid==0) {
            close(dir);return existing;
        }
    }
    if(fstatat(dir,endpointName,&old,AT_SYMLINK_NOFOLLOW)==0) {
        if(!S_ISSOCK(old.st_mode) || old.st_uid!=0 || unlinkat(dir,endpointName,0)!=0){close(dir);return nil;}
    } else if(errno!=ENOENT){close(dir);return nil;}
    struct stat identity;
    int listener=idh_bind_container_listener(dir,&identity);
    static int lastBindError;
    if(listener<0){
        int error=errno;
        if(error!=lastBindError)NSLog(@"idhjd: native container listener bind failed errno=%d",error);
        lastBindError=error;close(dir);errno=error;return nil;
    }
    lastBindError=0;
    if(!generationCurrent(generation)) {
        close(listener);unpublish(dir,&identity);close(dir);errno=ECANCELED;return nil;
    }
    dispatch_source_t source=factory(listener); // Factory always consumes the FD.
    if(!source){unpublish(dir,&identity);close(dir);return nil;}
    IDHContainerEndpoint *record=[IDHContainerEndpoint new];
    record.directory=dir;record.bundle=bundle;record.identity=identity;record.source=source;
    return record;
}

static void refreshAt(NSArray<NSString *> *enabledBundles, NSString *base,IDHContainerListenerFactory factory,uint64_t generation) {
    if(geteuid()!=0)return;
    static NSMutableDictionary<NSString *,IDHContainerEndpoint *> *published;
    static NSSet *lastScope;
    static NSTimeInterval lastScan;
    static BOOL capacityReported;
    if(!published)published=[NSMutableDictionary new];
    if(published.count<64)capacityReported=NO;
    NSSet *scope=[NSSet setWithArray:enabledBundles ?: @[]];
    // Revocation is authoritative even when container discovery is temporarily unavailable.
    for(NSString *home in published.allKeys)if(![scope containsObject:published[home].bundle]){
        if(retireEndpoint(published[home]))[published removeObjectForKey:home];
    }
    NSTimeInterval now=NSProcessInfo.processInfo.systemUptime;
    if([scope isEqual:lastScope] && now-lastScan<5)return;
    lastScope=scope;
    if(!scope.count){lastScan=now;return;}
    NSFileManager *fm=NSFileManager.defaultManager;
    NSError *listingError=nil;
    NSArray *entries=[fm contentsOfDirectoryAtPath:base error:&listingError];
    if(!entries){NSLog(@"idhjd: container transport discovery unavailable: %@",listingError.domain);return;}
    BOOL unknown=NO;
    // A successful listing is not enough to revoke an unknown entry. Confirm
    // disappearance/ownership change before dropping retained descriptors.
    for(NSString *home in published.allKeys){
        struct stat info;int result=lstat(home.fileSystemRepresentation,&info);int error=errno;
        if((result<0 && error==ENOENT) || (result==0 && (!S_ISDIR(info.st_mode) || info.st_uid!=501))){
            if(retireEndpoint(published[home]))[published removeObjectForKey:home];
        }
    }
    // Read only OS container identity metadata, never App documents or arbitrary supplied paths.
    for(NSString *entry in entries){
        if(![[NSUUID alloc] initWithUUIDString:entry])continue;
        NSString *home=[base stringByAppendingPathComponent:entry];
        struct stat info;
        if(lstat(home.fileSystemRepresentation,&info)!=0 || !S_ISDIR(info.st_mode) || info.st_uid!=501)continue;
        NSString *metadata=[home stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
        int fd=open(metadata.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        if(fd<0){if(published[home])unknown=YES;continue;}
        struct stat st;NSData *bytes=nil;
        if(fstat(fd,&st)==0 && S_ISREG(st.st_mode) && st.st_size>0 && st.st_size<=32768){
            NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)st.st_size];
            size_t offset=0;
            while(offset<data.length){
                ssize_t count=pread(fd,(char*)data.mutableBytes+offset,data.length-offset,(off_t)offset);
                if(count<0 && errno==EINTR)continue;
                if(count<=0)break;
                offset+=(size_t)count;
            }
            if(offset==data.length)bytes=data;
        }
        close(fd);
        NSDictionary *identity=bytes?[NSPropertyListSerialization propertyListWithData:bytes options:NSPropertyListImmutable format:NULL error:NULL]:nil;
        NSString *bundle=[identity isKindOfClass:NSDictionary.class] && [identity[@"MCMMetadataIdentifier"] isKindOfClass:NSString.class]?identity[@"MCMMetadataIdentifier"]:nil;
        if(!bundle){if(published[home])unknown=YES;continue;}
        if([scope containsObject:bundle]){
            if(!generationCurrent(generation)){unknown=YES;break;}
            if(!published[home] && published.count>=64){
                if(!capacityReported)NSLog(@"idhjd: container listener capacity exhausted limit=64 errno=%d; scope is preserved, endpoint unavailable",EMFILE);
                capacityReported=YES;errno=EMFILE;unknown=YES;continue;
            }
            IDHContainerEndpoint *old=published[home];
            IDHContainerEndpoint *record=publish(home,bundle,old,factory,generation);
            if(record){
                if(old && old!=record)retireEndpoint(old);
                published[home]=record;
            }else unknown=YES;
        }else if(published[home]){if(retireEndpoint(published[home]))[published removeObjectForKey:home];}
    }
    // Unknown is not a revocation: retain verified links, retry on the next state tick.
    lastScan=unknown?now-5:now;
}

static dispatch_queue_t transportWorker;
static void initializeTransport(void) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        transportLock=[NSLock new];
        transportWorker=dispatch_queue_create("com.iosdecrypthub.container.transport",DISPATCH_QUEUE_SERIAL);
        dispatch_set_target_queue(transportWorker,dispatch_get_global_queue(QOS_CLASS_UTILITY,0));
    });
}
static void scheduleTransport(void) {
    dispatch_async(transportWorker, ^{
        @autoreleasepool {
            for(;;) {
                [transportLock lock];
                NSArray *snapshot=requestedBundles;IDHContainerListenerFactory factory=requestedFactory;
                uint64_t generation=requestedGeneration;
                [transportLock unlock];
                refreshAt(snapshot,@"/var/mobile/Containers/Data/Application",factory,generation);
                [transportLock lock];
                if(generation==requestedGeneration){transportRunning=NO;[transportLock unlock];break;}
                [transportLock unlock];
            }
        }
    });
}
// Configure exactly once, before any authenticated listener is served. Requests
// made during service construction are retained, never replayed as an old scope.
void IDHConfigureContainerTransport(IDHContainerListenerFactory factory) {
    if(!factory || geteuid()!=0)return;
    initializeTransport();[transportLock lock];
    if(requestedFactory){[transportLock unlock];return;}
    requestedFactory=[factory copy];
    BOOL schedule=requestedBundles && !transportRunning;
    if(schedule)transportRunning=YES;
    [transportLock unlock];
    if(schedule)scheduleTransport();
}
void IDHRefreshContainerTransport(NSArray<NSString *> *enabledBundles) {
    if(geteuid()!=0)return;
    initializeTransport();
    NSArray *bundles=[enabledBundles copy] ?: @[];
    NSSet *scope=[NSSet setWithArray:bundles];
    [transportLock lock];
    if(![scope isEqual:requestedScope]){requestedScope=scope;requestedGeneration++;}
    requestedBundles=bundles;
    BOOL schedule=requestedFactory && !transportRunning;
    if(schedule)transportRunning=YES;
    [transportLock unlock];
    if(schedule)scheduleTransport();
}
