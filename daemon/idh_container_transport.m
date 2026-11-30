#import "idh_container_transport.h"
#import "../src/session/idh_session_ipc.h"
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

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
static int publish(NSString *home, struct stat *listener) {
    int dir=endpointDirectory(home,YES);
    if(dir<0)return -1;
    struct stat old;
    BOOL ok=YES;
    if(fstatat(dir,endpointName,&old,AT_SYMLINK_NOFOLLOW)==0){
        if(sameSocket(&old,listener))return dir;
        // Inside this verified root-only write domain, App cannot swap the checked entry.
        ok=S_ISSOCK(old.st_mode) && old.st_uid==0 && unlinkat(dir,endpointName,0)==0;
    }else if(errno!=ENOENT)ok=NO;
    if(ok)ok=linkat(AT_FDCWD,IDHSessionSocketPath.fileSystemRepresentation,dir,endpointName,0)==0;
    if(ok)ok=fstatat(dir,endpointName,&old,AT_SYMLINK_NOFOLLOW)==0 && sameSocket(&old,listener);
    if(ok)return dir;
    close(dir);return -1;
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
@end
@implementation IDHContainerEndpoint
- (void)dealloc { if(_directory>=0)close(_directory); }
@end

static void refreshAt(NSArray<NSString *> *enabledBundles, NSString *base) {
    if(geteuid()!=0)return;
    static NSMutableDictionary<NSString *,IDHContainerEndpoint *> *published;
    static NSSet *lastScope;
    static NSTimeInterval lastScan;
    if(!published)published=[NSMutableDictionary new];
    NSSet *scope=[NSSet setWithArray:enabledBundles ?: @[]];
    struct stat listener;
    if(lstat(IDHSessionSocketPath.fileSystemRepresentation,&listener)!=0 || !S_ISSOCK(listener.st_mode) || listener.st_uid!=0)return;
    // Revocation is authoritative even when container discovery is temporarily unavailable.
    for(NSString *home in published.allKeys)if(![scope containsObject:published[home].bundle]){
        if(unpublish(published[home].directory,&listener))[published removeObjectForKey:home];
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
            if(unpublish(published[home].directory,&listener))[published removeObjectForKey:home];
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
            int dir=publish(home,&listener);
            if(dir>=0){
                IDHContainerEndpoint *old=published[home];
                if(old){
                    struct stat a,b;
                    if(fstat(old.directory,&a)==0 && fstat(dir,&b)==0 && (a.st_dev!=b.st_dev || a.st_ino!=b.st_ino))unpublish(old.directory,&listener);
                }
                IDHContainerEndpoint *record=[IDHContainerEndpoint new];record.directory=dir;record.bundle=bundle;
                published[home]=record;
            }else unknown=YES;
        }else if(published[home]){if(unpublish(published[home].directory,&listener))[published removeObjectForKey:home];}
    }
    // Unknown is not a revocation: retain verified links, retry on the next state tick.
    lastScan=unknown?now-5:now;
}

void IDHRefreshContainerTransport(NSArray<NSString *> *enabledBundles) {
    refreshAt(enabledBundles,@"/var/mobile/Containers/Data/Application");
}
