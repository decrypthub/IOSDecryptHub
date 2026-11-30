// Supplemental exact-source refreshAt tests. Never call the exported fixed-base
// function: only a fresh test-owned directory is enumerated. Keep base test SHA.
#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <sys/stat.h>
#include <unistd.h>
static ssize_t test_metadata_pread(int,void *,size_t,off_t);
#define pread test_metadata_pread
#define main IDHTransportBaseMainNotRun
#include "sandbox_transport_runtime_test.m"
#undef main
#undef pread

static NSString *ownedBase;
static BOOL listingNil;
static unsigned listingHits,listingCalls,readHits,readFault;
static NSArray *lastTestScope;
static dev_t metadataDev;static ino_t metadataIno;
static IMP originalListing;static Method listingMethod;
static NSArray *listDirectory(id target,SEL selector,NSString *path,NSError **error){
    if([path isEqual:ownedBase])listingCalls++;
    if(listingNil&&[path isEqual:ownedBase]){listingHits++;if(error)*error=[NSError errorWithDomain:NSPOSIXErrorDomain code:EIO userInfo:nil];return nil;}
    return ((id(*)(id,SEL,id,NSError **))originalListing)(target,selector,path,error);
}
static ssize_t test_metadata_pread(int fd,void *buffer,size_t count,off_t offset){
    struct stat st;
    if(readFault&&fstat(fd,&st)==0&&st.st_dev==metadataDev&&st.st_ino==metadataIno){
        readHits++;
        if(readFault==1&&readHits==1){errno=EINTR;return -1;} // explicitly injected leaf errno
        if(readFault==2)return pread(fd,buffer,MIN(count,(size_t)7),offset); // REAL short read
        if(readFault==3){if(readHits>1)return 0;return pread(fd,buffer,MIN(count,(size_t)3),offset);}
        if(readFault==4){errno=EIO;return -1;} // explicitly injected metadata leaf error
    }
    return pread(fd,buffer,count,offset);
}
static NSString *const fixtureBundle=@"org.idh.owned.transport.refresh";
static void scanOwned(void){
    static BOOL toggle;toggle=!toggle;
    // Toggle a nonexistent second identity to bypass the production scan throttle
    // without changing this fixture App's actual enabled scope or faking a clock.
    lastTestScope=toggle?@[fixtureBundle,@"org.idh.owned.absent"]:@[fixtureBundle];
    refreshAt(lastTestScope,ownedBase);
}
static unsigned descriptorsFor(const struct stat *identity){
    long limit=sysconf(_SC_OPEN_MAX);if(limit<0||limit>8192)limit=8192;unsigned count=0;
    for(int fd=0;fd<limit;fd++){struct stat st;if(fstat(fd,&st)==0&&st.st_dev==identity->st_dev&&st.st_ino==identity->st_ino)count++;}
    return count;
}
static BOOL aliasExists(NSString *h){struct stat st;NSString *path=[h stringByAppendingPathComponent:@".idh3/s"];return lstat(path.fileSystemRepresentation,&st)==0&&sameSocket(&st,&listenerIdentity);}
static BOOL writeBytes(NSString *path,NSData *bytes){int fd=open(path.fileSystemRepresentation,O_WRONLY|O_CREAT|O_TRUNC|O_NOFOLLOW,0600);if(fd<0)return NO;BOOL ok=write(fd,bytes.bytes,bytes.length)==(ssize_t)bytes.length&&fsync(fd)==0;close(fd);return ok;}
static NSDictionary *makeContainer(void){
    NSString *h=[ownedBase stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    if(mkdir(h.fileSystemRepresentation,0700)||chown(h.fileSystemRepresentation,501,501)||chmod(h.fileSystemRepresentation,0700)){perror("test container");exit(2);}
    NSString *metadata=[h stringByAppendingPathComponent:@".com.apple.mobile_container_manager.metadata.plist"];
    NSData *bytes=[NSPropertyListSerialization dataWithPropertyList:@{@"MCMMetadataIdentifier":fixtureBundle,@"fixtureOnly":@YES} format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];
    if(!writeBytes(metadata,bytes)){perror("synthetic metadata");exit(2);}
    struct stat st;if(lstat(metadata.fileSystemRepresentation,&st)){perror("metadata identity");exit(2);}metadataDev=st.st_dev;metadataIno=st.st_ino;
    return @{@"home":h,@"metadata":metadata,@"bytes":bytes};
}
static void faults(void){
    NSDictionary *c=makeContainer();NSString *h=c[@"home"],*metadata=c[@"metadata"];NSData *valid=c[@"bytes"];
    scanOwned();struct stat directory={0};NSString *d=[h stringByAppendingPathComponent:@".idh3"];
    BOOL found=stat(d.fileSystemRepresentation,&directory)==0;
    check(found&&aliasExists(h),"refresh_publishes_only_owned_synthetic_container");
    check(found&&descriptorsFor(&directory)==1,"refresh_holds_one_real_directory_descriptor");
    if(!found)return;
    NSDictionary *awaiting=makeContainer();NSString *awaitingHome=awaiting[@"home"];
    listingNil=YES;listingHits=0;scanOwned();
    check(listingHits==1&&aliasExists(h)&&descriptorsFor(&directory)==1,"nil_listing_keeps_verified_alias_and_fd");
    listingNil=NO;unsigned beforeRetry=listingCalls;refreshAt(lastTestScope,ownedBase);
    check(listingCalls>beforeRetry&&aliasExists(awaitingHome),"nil_listing_retries_same_scope_on_next_state_tick");
    struct stat originalMetadata;if(lstat(metadata.fileSystemRepresentation,&originalMetadata)==0){metadataDev=originalMetadata.st_dev;metadataIno=originalMetadata.st_ino;}
    // Revocation must not depend on discovery succeeding.
    listingNil=YES;
    refreshAt(@[],ownedBase);
    check(!aliasExists(h)&&descriptorsFor(&directory)==0,"scope_off_revokes_even_while_listing_is_unavailable");
    listingNil=NO;scanOwned();check(aliasExists(h)&&descriptorsFor(&directory)==1,"scope_reenable_recovers_verified_alias");
    readFault=1;readHits=0;scanOwned();
    printf("FAULT_SAMPLE injected=EINTR metadata_pread_calls=%u\n",readHits);
    check(readHits>=2&&aliasExists(h)&&descriptorsFor(&directory)==1,"metadata_EINTR_retried_without_alias_loss");
    readFault=2;readHits=0;scanOwned();
    printf("FAULT_SAMPLE real_short_pread_limit=7 calls=%u\n",readHits);
    check(readHits>1&&aliasExists(h)&&descriptorsFor(&directory)==1,"real_short_pread_reassembled_without_alias_loss");
    readFault=3;readHits=0;scanOwned();
    check(readHits>=2&&aliasExists(h)&&descriptorsFor(&directory)==1,"partial_metadata_then_EOF_is_unknown_not_revocation");
    readFault=4;readHits=0;scanOwned();
    check(readHits>0&&aliasExists(h)&&descriptorsFor(&directory)==1,"metadata_EIO_is_unknown_not_revocation");
    readFault=0;
    check(writeBytes(metadata,[@"temporarily-not-a-plist" dataUsingEncoding:NSUTF8StringEncoding]),"write_owned_temporary_bad_metadata");scanOwned();
    check(aliasExists(h)&&descriptorsFor(&directory)==1,"temporarily_bad_metadata_keeps_verified_alias");
    check(writeBytes(metadata,valid),"restore_exact_synthetic_metadata");scanOwned();
    check(aliasExists(h)&&descriptorsFor(&directory)==1,"metadata_recovery_keeps_single_descriptor");
    refreshAt(@[],ownedBase);check(!aliasExists(h)&&descriptorsFor(&directory)==0,"final_explicit_revoke_closes_descriptor");
}
static void homeRotation(void){
    NSDictionary *old=makeContainer();NSString *oldHome=old[@"home"];scanOwned();
    NSString *oldDir=[oldHome stringByAppendingPathComponent:@".idh3"];struct stat before={0};BOOL found=stat(oldDir.fileSystemRepresentation,&before)==0;
    check(found&&descriptorsFor(&before)==1,"rotation_initial_root_dirfd_exists");if(!found)return;
    NSString *retired=[@(rootPath) stringByAppendingPathComponent:[@"retired-" stringByAppendingString:NSUUID.UUID.UUIDString]];
    check(rename(oldHome.fileSystemRepresentation,retired.fileSystemRepresentation)==0,"move_only_test_HOME_out_of_discovery_base");
    NSDictionary *next=makeContainer();NSString *nextHome=next[@"home"];scanOwned();
    NSString *oldAlias=[retired stringByAppendingPathComponent:@".idh3/s"];struct stat noSocket;
    BOOL removed=lstat(oldAlias.fileSystemRepresentation,&noSocket)!=0&&errno==ENOENT;
    printf("FD_SAMPLE old_dir_inode=%llu matching_fds=%u scan_bound=8192\n",(unsigned long long)before.st_ino,descriptorsFor(&before));
    check(removed&&descriptorsFor(&before)==0,"confirmed_HOME_disappearance_revokes_old_alias_and_closes_fd");
    NSString *nextDir=[nextHome stringByAppendingPathComponent:@".idh3"];struct stat after={0};BOOL got=stat(nextDir.fileSystemRepresentation,&after)==0;
    check(got&&aliasExists(nextHome)&&descriptorsFor(&after)==1,"new_UUID_HOME_publishes_independent_single_fd");
    if(got){
        check(chown(nextHome.fileSystemRepresentation,0,0)==0,"change_only_test_HOME_owner");scanOwned();
        check(!aliasExists(nextHome)&&descriptorsFor(&after)==0,"confirmed_owner_change_revokes_and_closes_fd");
    }
    refreshAt(@[],ownedBase);
}
static void osUnlinkedDirectory(void){
    NSDictionary *c=makeContainer();NSString *h=c[@"home"];scanOwned();NSString *directory=[h stringByAppendingPathComponent:@".idh3"];struct stat old={0};BOOL got=stat(directory.fileSystemRepresentation,&old)==0;
    check(got&&descriptorsFor(&old)==1,"unlinked_dir_initial_retained_fd");if(!got)return;
    int fd=open(directory.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW);
    BOOL removed=fd>=0&&unlinkat(fd,"s",0)==0&&unlinkat(fd,".owner",0)==0;
    if(fd>=0)close(fd);
    removed=removed&&rmdir(directory.fileSystemRepresentation)==0&&unlink([c[@"metadata"] fileSystemRepresentation])==0&&rmdir(h.fileSystemRepresentation)==0;
    check(removed,"remove_only_owned_fixture_dir_and_metadata_like_OS_cleanup");scanOwned();
    check(descriptorsFor(&old)==0,"already_unlinked_root_directory_record_is_closed");refreshAt(@[],ownedBase);
}
int main(void){@autoreleasepool{
    if(geteuid()!=0){puts("SKIP root_required refresh faults; no fake uid0 or fixture writes");return 77;}
    signal(SIGPIPE,SIG_IGN);umask(0077);char pattern[]="/private/var/tmp/idh-refresh.XXXXXX";char *fresh=mkdtemp(pattern);if(!fresh){perror("mkdtemp");return 2;}strlcpy(rootPath,fresh,sizeof(rootPath));
    if(chmod(rootPath,0755)||chdir(rootPath)||mkdir("state",0700)||mkdir("containers",0755)||chmod("containers",0755)){perror("owned refresh fixture");return 2;}
    ownedBase=[@(rootPath) stringByAppendingPathComponent:@"containers"];
    struct sockaddr_un a;if(!addr(IDHSessionSocketPath.fileSystemRepresentation,&a))return 2;listener=socket(AF_UNIX,SOCK_STREAM,0);
    if(listener<0||bind(listener,(void*)&a,sizeof(a))||chmod(IDHSessionSocketPath.fileSystemRepresentation,0666)||listen(listener,8)||lstat(IDHSessionSocketPath.fileSystemRepresentation,&listenerIdentity)){perror("private listener");return 2;}
    listingMethod=class_getInstanceMethod(object_getClass(NSFileManager.defaultManager),@selector(contentsOfDirectoryAtPath:error:));
    if(!listingMethod){puts("SKIP real NSFileManager listing method unavailable");return 77;}originalListing=method_getImplementation(listingMethod);method_setImplementation(listingMethod,(IMP)listDirectory);
    printf("ROOT_ONLY_REFRESH source=%s base=%s boundary=SYNTHETIC_METADATA_POSIX_ONLY\n",IDH_SANDBOX_TRANSPORT_SOURCE,ownedBase.fileSystemRepresentation);
    @try{faults();homeRotation();osUnlinkedDirectory();}
    @finally{method_setImplementation(listingMethod,originalListing);close(listener);listener=-1;}
    printf("SUMMARY pass=%u fail=%u skip=%u retainedRoot=%s\n",passCount,failCount,skipCount,rootPath);return failCount?1:(skipCount?77:0);
}}
